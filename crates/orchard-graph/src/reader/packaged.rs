//! The readers for Java, C#, Go and Ruby: languages whose imports name a package, a namespace
//! or a file, and whose names are then used without saying where they come from.
//!
//! Each reader first makes a copy of the text in which comments and the inside of strings are
//! blank (`blank_text`), byte for byte as long as the text. Everything is then found in that
//! copy, so a word in a comment or a string is never taken for code.
//!
//! What an import becomes (`links/packages.rs` reads this):
//!   Java   `import a.b.C;`            module "a.b.C", name "C"
//!          `import a.b.*;`            module "a.b", name "*"
//!          `import static a.b.C.max;` module "a.b.C.max", name "max"
//!   C#     `using A.B;`               module "A.B", name "*"
//!          `using X = A.B.C;`         module "A.B.C", name "C", as "X"
//!   Go     `import x "a/b"`           module "a/b", name "b", as "x"; `_ "a/b"`: name ""
//!   Ruby   `require_relative "x"`     module "./x", name "*"; `require "x"`: module "x"
//!
//! A call keeps what stands before the dot in `on`: `repo.find(1)` has `on` "repo". When that
//! is not a plain name, such as `make().find(1)`, `on` is `NO_NAME`.

use super::code::{extract_common_refs, line_starts};
use super::file_piece;
use crate::types::sha256_bytes as sha256;
use crate::types::{Piece, Reading, Ref};
use regex::Regex;
use std::sync::OnceLock;

/// The receiver of a call that is not a plain name.
pub const NO_NAME: &str = "()";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lang {
    Java,
    CSharp,
    Go,
    Ruby,
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

// ── comments and strings made blank ─────────────────────────────────────────

struct Blank<'a> {
    src: &'a [u8],
    out: Vec<u8>,
}

impl Blank<'_> {
    fn at(&self, i: usize) -> u8 {
        self.src.get(i).copied().unwrap_or(0)
    }

    fn starts(&self, i: usize, s: &str) -> bool {
        self.src.get(i..).is_some_and(|r| r.starts_with(s.as_bytes()))
    }

    /// Makes `from..to` blank. Line ends stay.
    fn wipe(&mut self, from: usize, to: usize) {
        let to = to.min(self.out.len());
        for b in self.out.get_mut(from..to).into_iter().flatten() {
            if *b != b'\n' {
                *b = b' ';
            }
        }
    }

    fn line_end(&self, from: usize) -> usize {
        self.src[from..].iter().position(|b| *b == b'\n').map_or(self.src.len(), |k| from + k)
    }

    fn find(&self, from: usize, s: &str) -> Option<usize> {
        let s = s.as_bytes();
        self.src.get(from..)?.windows(s.len()).position(|w| w == s).map(|k| from + k)
    }

    /// The last byte before `i` that is not a space, on the same line.
    fn before(&self, i: usize) -> Option<usize> {
        (0..i).rev().take_while(|k| self.out[*k] != b'\n').find(|k| !self.out[*k].is_ascii_whitespace())
    }

    /// The place after a string that starts at `i` with the quote `q`. The inside is made blank.
    fn string(&mut self, i: usize, q: u8, escapes: bool, one_line: bool) -> usize {
        let mut j = i + 1;
        while j < self.src.len() {
            let b = self.src[j];
            if b == b'\\' && escapes {
                j += 2;
                continue;
            }
            if b == q || (b == b'\n' && one_line) {
                break;
            }
            j += 1;
        }
        self.wipe(i + 1, j);
        if self.at(j) == q { j + 1 } else { j.min(self.src.len()) }
    }

    /// C#: `@"…"` (a quote is written twice), `$"…{x}…"`, `"""…"""`. Returns the place after it.
    fn csharp_string(&mut self, i: usize) -> Option<usize> {
        let mut j = i;
        let (mut verbatim, mut holes) = (false, false);
        while matches!(self.at(j), b'@' | b'$') {
            verbatim |= self.at(j) == b'@';
            holes |= self.at(j) == b'$';
            j += 1;
        }
        if self.at(j) != b'"' {
            return None;
        }
        let quotes = self.src[j..].iter().take_while(|b| **b == b'"').count();
        if quotes >= 3 {
            let end = self.find(j + quotes, &"\"".repeat(quotes)).map_or(self.src.len(), |e| e + quotes);
            self.wipe(j + 1, end.saturating_sub(1));
            return Some(end);
        }
        let start = j;
        j += 1;
        let mut depth = 0usize;
        while j < self.src.len() {
            let b = self.src[j];
            if holes && (b == b'{' || b == b'}') {
                if self.at(j + 1) == b && depth == 0 {
                    j += 2;
                    continue;
                }
                depth = if b == b'{' { depth + 1 } else { depth.saturating_sub(1) };
            } else if b == b'\\' && !verbatim {
                j += 2;
                continue;
            } else if b == b'"' {
                if verbatim && self.at(j + 1) == b'"' {
                    j += 2;
                    continue;
                }
                if depth == 0 {
                    break;
                }
                // A string inside a hole.
                j += 1;
                while j < self.src.len() && !matches!(self.src[j], b'"' | b'\n') {
                    j += if self.src[j] == b'\\' { 2 } else { 1 };
                }
            } else if b == b'\n' && !verbatim {
                break;
            }
            j += 1;
        }
        let j = j.min(self.src.len());
        self.wipe(start + 1, j);
        Some(if self.at(j) == b'"' { j + 1 } else { j })
    }

    fn braces(&mut self, lang: Lang) {
        let mut i = 0;
        while i < self.src.len() {
            let b = self.src[i];
            i = match b {
                b'/' if self.at(i + 1) == b'/' => {
                    let e = self.line_end(i);
                    self.wipe(i, e);
                    e
                }
                b'/' if self.at(i + 1) == b'*' => {
                    let e = self.find(i + 2, "*/").map_or(self.src.len(), |e| e + 2);
                    self.wipe(i, e);
                    e
                }
                // #region, #if: not code.
                b'#' if lang == Lang::CSharp && self.before(i).is_none() => {
                    let e = self.line_end(i);
                    self.wipe(i, e);
                    e
                }
                b'"' | b'@' | b'$' if lang == Lang::CSharp => self.csharp_string(i).unwrap_or(i + 1),
                b'"' if lang == Lang::Java && self.starts(i, "\"\"\"") => {
                    let mut e = i + 3;
                    while e < self.src.len() && !self.starts(e, "\"\"\"") {
                        e += if self.src[e] == b'\\' { 2 } else { 1 };
                    }
                    let e = (e + 3).min(self.src.len());
                    self.wipe(i + 1, e.saturating_sub(1));
                    e
                }
                b'"' | b'\'' => self.string(i, b, true, true),
                b'`' if lang == Lang::Go => self.string(i, b, false, false),
                _ => i + 1,
            };
        }
    }

    fn ruby(&mut self) {
        let mut i = 0;
        // Here-documents that were named on this line: (its closing word, may be indented).
        let mut waiting: Vec<(Vec<u8>, bool)> = Vec::new();
        let n = self.src.len();
        while i < n {
            let b = self.src[i];
            let line_start = i == 0 || self.src[i - 1] == b'\n';
            if line_start && self.starts(i, "=begin") {
                let e = self.find(i, "\n=end").map_or(n, |e| self.line_end(e + 1));
                self.wipe(i, e);
                i = e;
                continue;
            }
            if line_start && (self.starts(i, "__END__\n") || self.starts(i, "__END__\r")) {
                self.wipe(i, n);
                return;
            }
            let last = self.before(i);
            // Does a value start here (and not an operator between two values)?
            let opens = match last {
                None => true,
                Some(k) if is_word(self.out[k]) => {
                    let from = (0..=k).rev().take_while(|x| is_word(self.out[*x])).last().unwrap_or(k);
                    let word = std::str::from_utf8(&self.out[from..=k]).unwrap_or("");
                    matches!(word, "if" | "unless" | "when" | "and" | "or" | "not" | "return" | "while" | "until" | "in" | "elsif" | "then" | "puts" | "raise")
                        || (k + 1 < i && !matches!(self.at(i + 1), b' ' | b'=' | b'\n') && !word.as_bytes()[0].is_ascii_digit())
                }
                Some(k) => !matches!(self.out[k], b')' | b']' | b'}' | b'"' | b'\'' | b'`'),
            };
            i = match b {
                b'\n' => {
                    let mut at = i + 1;
                    for (word, indented) in std::mem::take(&mut waiting) {
                        while at < n {
                            let e = self.line_end(at);
                            let line = &self.src[at..e];
                            let shown = if indented { line.trim_ascii() } else { line.trim_ascii_end() };
                            let done = shown == word.as_slice();
                            self.wipe(at, e);
                            at = (e + 1).min(n);
                            if done {
                                break;
                            }
                        }
                    }
                    at.max(i + 1)
                }
                b'#' => {
                    let e = self.line_end(i);
                    self.wipe(i, e);
                    e
                }
                b'?' if opens && is_word(self.at(i + 1)) && !is_word(self.at(i + 2)) => i + 2,
                b'"' | b'\'' | b'`' if i > 0 && self.src[i - 1] == b'$' => i + 1,
                b'"' | b'\'' | b'`' => self.string(i, b, true, false),
                b'<' if self.starts(i, "<<") => {
                    let mut j = i + 2;
                    let indented = matches!(self.at(j), b'~' | b'-');
                    j += usize::from(indented);
                    let q = matches!(self.at(j), b'"' | b'\'' | b'`').then(|| self.at(j));
                    j += usize::from(q.is_some());
                    let len = self.src[j..].iter().take_while(|b| b.is_ascii_alphanumeric() || **b == b'_').count();
                    let named = len > 0 && (indented || q.is_some() || (self.at(j).is_ascii_uppercase() && opens));
                    if named {
                        waiting.push((self.src[j..j + len].to_vec(), indented));
                        let e = j + len + usize::from(q.is_some());
                        self.wipe(i, e);
                        // A quote stays, so that a string is still seen here.
                        self.out[i] = b'"';
                        self.out[i + 1] = b'"';
                        e
                    } else {
                        i + 2
                    }
                }
                b'%' if opens => {
                    let kind = usize::from(matches!(self.at(i + 1), b'w' | b'W' | b'i' | b'I' | b'q' | b'Q' | b'r' | b's' | b'x'));
                    let open = self.at(i + 1 + kind);
                    let close = match open {
                        b'(' => b')',
                        b'[' => b']',
                        b'{' => b'}',
                        b'<' => b'>',
                        b'|' | b'!' | b'/' if kind == 1 => open,
                        _ => 0,
                    };
                    if close == 0 {
                        i + 1
                    } else {
                        let mut j = i + 2 + kind;
                        let mut depth = 1usize;
                        while j < n && depth > 0 {
                            let c = self.src[j];
                            if c == b'\\' {
                                j += 1;
                            } else if c == close {
                                depth -= 1;
                            } else if c == open {
                                depth += 1;
                            }
                            j += 1;
                        }
                        self.wipe(i, j);
                        self.out[i] = b'"';
                        self.out[i + 1] = b'"';
                        j.min(n)
                    }
                }
                b'/' if opens => {
                    let e = self.line_end(i);
                    let mut j = i + 1;
                    let mut class = false;
                    while j < e && (class || self.src[j] != b'/') {
                        match self.src[j] {
                            b'\\' => j += 1,
                            b'[' => class = true,
                            b']' => class = false,
                            _ => {}
                        }
                        j += 1;
                    }
                    if j < e {
                        self.wipe(i, j + 1);
                        self.out[i] = b'"';
                        self.out[j] = b'"';
                        j + 1
                    } else {
                        i + 1
                    }
                }
                _ => i + 1,
            };
        }
    }
}

/// The text with every comment and the inside of every string made blank. As long as the text.
fn blank_text(text: &str, lang: Lang) -> String {
    let mut b = Blank { src: text.as_bytes(), out: text.as_bytes().to_vec() };
    if lang == Lang::Ruby {
        b.ruby();
    } else {
        b.braces(lang);
    }
    // Only whole strings and comments are wiped, so this stays valid; if it ever does not,
    // the odd bytes become blanks of the same length.
    String::from_utf8(b.out).unwrap_or_else(|e| e.into_bytes().iter().map(|b| if b.is_ascii() { char::from(*b) } else { ' ' }).collect())
}

// ── what every reader needs ─────────────────────────────────────────────────

struct Maker<'a> {
    text: &'a str,
    code: String,
    starts: Vec<usize>,
    pieces: Vec<Piece>,
    refs: Vec<Ref>,
    /// Places in `code` that hold a name being declared or an import: no call starts there.
    quiet: Vec<(usize, usize)>,
}

struct Decl<'s> {
    kind: &'s str,
    name: &'s str,
    qual: String,
    parent: Option<String>,
    start: usize,
    /// Where the head ends (the body starts).
    head_end: usize,
    end: usize,
    exported: bool,
}

impl<'a> Maker<'a> {
    fn new(path: &str, text: &'a str, lang: Lang) -> Self {
        Self { text, code: blank_text(text, lang), starts: line_starts(text), pieces: vec![file_piece(path, text)], refs: Vec::new(), quiet: Vec::new() }
    }

    fn line_of(&self, at: usize) -> usize {
        self.starts.partition_point(|s| *s <= at).max(1)
    }

    fn line_text(&self, line: usize) -> &'a str {
        let from = self.starts.get(line - 1).copied().unwrap_or(0);
        self.text[from..].lines().next().unwrap_or("").trim()
    }

    fn clip(s: &str) -> String {
        let s = s.trim();
        let end = (0..=s.len().min(200)).rev().find(|k| s.is_char_boundary(*k)).unwrap_or(0);
        s[..end].to_string()
    }

    fn piece(&mut self, d: Decl) {
        // The piece starts with its line when nothing else stands before it there.
        let line = self.line_of(d.start);
        let line_start = self.starts.get(line - 1).copied().unwrap_or(0);
        let start = if self.text[line_start..d.start].trim().is_empty() { line_start } else { d.start };
        let end = d.end.clamp(start, self.text.len());
        let mut head_end = d.head_end.clamp(d.start, self.text.len());
        while !self.text.is_char_boundary(head_end) {
            head_end -= 1;
        }
        let sig = self.text[d.start..head_end].split_whitespace().collect::<Vec<_>>().join(" ");
        self.pieces.push(Piece {
            kind: d.kind.to_string(),
            name: d.name.to_string(),
            qual: d.qual,
            parent: d.parent,
            start,
            end,
            line,
            end_line: self.line_of(end.saturating_sub(1).max(start)),
            sig: Self::clip(&sig),
            body: sha256(&self.text.as_bytes()[start..end]),
            exported: d.exported,
        });
    }

    fn refer(&mut self, kind: &str, from: &str, name: &str, at: usize, on: Option<String>) -> &mut Ref {
        let line = self.line_of(at);
        let text = Self::clip(self.line_text(line));
        self.refs.push(Ref { kind: kind.to_string(), from: from.to_string(), name: name.to_string(), module: None, line, text, as_name: None, on, re: false });
        let last = self.refs.len() - 1;
        &mut self.refs[last]
    }

    /// `A.B.C` split into the last name and what stands before it.
    fn refer_type(&mut self, from: &str, written: &str, at: usize) {
        let (on, name) = match written.rsplit_once('.') {
            Some((on, name)) => (Some(on.to_string()), name),
            None => (None, written),
        };
        if !name.is_empty() {
            self.refer("extends", from, name, at, on);
        }
    }

    /// The calls that `found` gives, in the order of the text, each with the innermost piece it
    /// stands in. `found`: (place, name, receiver).
    fn calls(&mut self, mut found: Vec<(usize, String, Option<String>)>) {
        found.sort_by_key(|c| c.0);
        found.dedup_by_key(|c| c.0);
        self.quiet.sort_unstable();
        let mut order: Vec<usize> = (1..self.pieces.len()).collect();
        order.sort_by_key(|k| (self.pieces[*k].start, usize::MAX - self.pieces[*k].end));
        let mut open: Vec<usize> = Vec::new();
        let (mut next, mut hush) = (0, 0);
        for (at, name, on) in found {
            while next < order.len() && self.pieces[order[next]].start <= at {
                open.push(order[next]);
                next += 1;
            }
            open.retain(|k| self.pieces[*k].end > at);
            while hush < self.quiet.len() && self.quiet[hush].1 <= at {
                hush += 1;
            }
            if self.quiet.get(hush).is_some_and(|q| q.0 <= at) {
                continue;
            }
            let from = open.last().map(|k| self.pieces[*k].qual.clone()).unwrap_or_default();
            self.refer("call", &from, &name, at, on);
        }
    }

    fn done(mut self, language: &str) -> Reading {
        extract_common_refs(self.text, &self.pieces, &mut self.refs, false);
        super::sql::embedded_tables(self.text, &mut self.pieces, &mut self.refs);
        Reading {
            language: Some(language.to_string()),
            pieces: self.pieces,
            refs: self.refs,
            keys: serde_json::Value::Object(Default::default()),
            problems: Vec::new(),
        }
    }
}

/// The place after the bracket that closes the one at `open`.
fn close_of(code: &[u8], open: usize) -> usize {
    let mut depth = 0usize;
    for (k, b) in code.iter().enumerate().skip(open) {
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return k + 1;
                }
            }
            _ => {}
        }
    }
    code.len()
}

/// The end of the inside of a block that ends at `end`, which may have no closing bracket.
fn inside_end(code: &[u8], open: usize, end: usize) -> usize {
    let closed = end > open + 1 && matches!(code[end - 1], b')' | b']' | b'}');
    if closed { end - 1 } else { end.max(open + 1) }
}

fn word_before(code: &[u8], end: usize) -> (usize, &str) {
    let from = (0..end).rev().take_while(|k| is_word(code[*k])).last().unwrap_or(end);
    (from, std::str::from_utf8(&code[from..end]).unwrap_or(""))
}

fn skip_back(code: &[u8], mut at: usize) -> usize {
    while at > 0 && code[at - 1].is_ascii_whitespace() {
        at -= 1;
    }
    at
}

/// What stands before the name at `at`: None when nothing does, the chain `a.b` when it is
/// plain names, else `NO_NAME`. Ruby writes `A::B` for a module in a module; that stays.
fn receiver(code: &[u8], at: usize) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut at = at;
    loop {
        let mut p = skip_back(code, at);
        let sep = if p >= 2 && &code[p - 2..p] == b"::" {
            p -= 2;
            "::"
        } else if p >= 1 && code[p - 1] == b'.' {
            if p >= 2 && code[p - 2] == b'.' {
                break; // a..b: a range, or `...args`
            }
            p -= 1;
            if p >= 1 && matches!(code[p - 1], b'?' | b'&') {
                p -= 1;
            }
            "."
        } else {
            break;
        };
        let p = skip_back(code, p);
        let (from, word) = word_before(code, p);
        if word.is_empty() || word.as_bytes()[0].is_ascii_digit() {
            return Some(NO_NAME.to_string());
        }
        if !parts.is_empty() {
            parts.push(sep.to_string());
        } else {
            parts.push(String::new());
        }
        parts.push(word.to_string());
        at = from;
    }
    if parts.is_empty() {
        return None;
    }
    // parts: ["", last, sep, word before it, …]; the separator belongs after the earlier word.
    let mut chain = parts[1].clone();
    for pair in parts[2..].chunks(2) {
        chain = format!("{}{}{chain}", pair[1], pair[0]);
    }
    Some(chain)
}

/// Where `Name` ends in `… Name<T, U<V>>`: at the end when no `<…>` stands there.
fn before_generics(s: &str) -> usize {
    let s = s.trim_end();
    let mut depth = 0i32;
    if s.ends_with('>') {
        for (k, b) in s.bytes().enumerate().rev() {
            match b {
                b'>' => depth += 1,
                b'<' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                return s[..k].trim_end().len();
            }
        }
    }
    s.len()
}

fn split_top(s: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let (mut depth, mut from) = (0i32, 0);
    for (k, c) in s.char_indices() {
        match c {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                out.push((from, &s[from..k]));
                from = k + 1;
            }
            _ => {}
        }
    }
    out.push((from, &s[from..]));
    out
}

/// The dotted name at the start of `s`, without what follows it (`<T>`, `(x)`, `where …`).
fn dotted(s: &str) -> &str {
    let s = s.trim_start();
    let end = s.bytes().position(|b| !(is_word(b) || b == b'.')).unwrap_or(s.len());
    s[..end].trim_matches('.')
}

// ── Java and C# ─────────────────────────────────────────────────────────────

const JAVA_WORDS: &[&str] = &[
    "if", "for", "while", "switch", "catch", "synchronized", "try", "return", "throw", "super", "this", "assert", "do", "else", "new",
    "instanceof", "case", "yield",
];
const CSHARP_WORDS: &[&str] = &[
    "if", "for", "foreach", "while", "switch", "catch", "try", "return", "throw", "this", "base", "do", "else", "new", "case", "lock",
    "using", "fixed", "typeof", "sizeof", "nameof", "default", "when", "await", "in", "is", "as", "checked", "unchecked", "stackalloc",
    "out", "ref", "var", "and", "or", "not", "where", "with", "void", "int", "delegate",
];

struct Family {
    lang: Lang,
    code: String,
}

impl Family {
    fn words(&self) -> &'static [&'static str] {
        if self.lang == Lang::Java { JAVA_WORDS } else { CSHARP_WORDS }
    }

    /// The place after annotations (`@X(…)`) or attributes (`[X(…)]`) at `at`.
    fn after_marks(&self, mut at: usize, to: usize) -> usize {
        let c = self.code.as_bytes();
        loop {
            while at < to && c[at].is_ascii_whitespace() {
                at += 1;
            }
            if at < to && self.lang == Lang::CSharp && c[at] == b'[' {
                at = close_of(c, at).min(to);
            } else if at < to && self.lang == Lang::Java && c[at] == b'@' && !self.code[at + 1..to].trim_start().starts_with("interface") {
                at += 1;
                while at < to && (is_word(c[at]) || c[at] == b'.') {
                    at += 1;
                }
                let next = at + self.code[at..to].len() - self.code[at..to].trim_start().len();
                if next < to && c[next] == b'(' {
                    at = close_of(c, next).min(to);
                }
            } else {
                return at;
            }
        }
    }

    /// The declarations in `from..to`, which stands in the piece `parent`.
    fn members(&self, m: &mut Maker, from: usize, to: usize, parent: Option<(&str, &str, bool)>) {
        static TYPE: OnceLock<Regex> = OnceLock::new();
        let type_head = TYPE.get_or_init(|| {
            Regex::new(r"^((?:[a-z][a-z-]*\s+)*?)(@\s*interface|class|interface|enum|record\s+struct|record\s+class|record|struct|namespace)\s+([A-Za-z_][\w.]*)").expect("a fixed pattern")
        });
        let c = self.code.as_bytes();
        let mut at = from;
        while at < to {
            // One step on from an odd sign can be the middle of a letter such as é.
            while !self.code.is_char_boundary(at) {
                at += 1;
            }
            let start = self.after_marks(at, to);
            // The head: up to `;`, a block, or the `=` of a value.
            let mut k = start;
            let mut open = None; // the first `(` of the head
            let mut valued = false;
            while k < to {
                match c[k] {
                    b';' | b'{' | b'}' => break,
                    b'(' => {
                        if !valued && open.is_none() {
                            open = Some(k);
                        }
                        k = close_of(c, k).min(to);
                        continue;
                    }
                    b'[' => {
                        k = close_of(c, k).min(to);
                        continue;
                    }
                    b'=' if c.get(k + 1) == Some(&b'>') => {
                        // C#: a body that is one expression. It ends at the `;`.
                        valued = true;
                    }
                    b'=' if open.is_none() && !self.code[start..k].trim_end().ends_with("operator") => valued = true,
                    _ => {}
                }
                k += 1;
            }
            let head_end = k;
            let head = &self.code[start..head_end];
            if k < to && c[k] == b'}' {
                at = k + 1;
                continue;
            }
            let block = (k < to && c[k] == b'{').then(|| (k + 1, close_of(c, k).min(to)));
            if let Some(cap) = type_head.captures(head).filter(|_| open.is_none_or(|o| self.is_record(&head[..o - start]))) {
                let word = cap[2].to_string();
                let name_at = start + cap.get(3).map_or(0, |x| x.start());
                let name = &self.code[name_at..name_at + cap[3].len()];
                let space = word == "namespace";
                // `namespace A;` holds the rest of the file. `record P(int x);` has no block.
                let (inner, end) = match block {
                    Some((a, b)) => (Some((a, inside_end(c, a - 1, b))), b),
                    None if space => (Some((k + 1, to)), to),
                    None => (None, (k + 1).min(to)),
                };
                let qual = parent.map_or_else(|| name.to_string(), |p| format!("{}.{name}", p.0));
                let exported = space || head.split_whitespace().any(|w| w == "public") || parent.is_some_and(|p| p.2);
                m.piece(Decl {
                    kind: if space { "type" } else { "class" },
                    name,
                    qual: qual.clone(),
                    parent: parent.map(|p| p.0.to_string()),
                    start,
                    head_end,
                    end,
                    exported,
                });
                m.quiet.push((start, head_end));
                self.bases(m, &qual, name_at + name.len(), head_end);
                if let Some((mut a, b)) = inner {
                    if word == "enum" {
                        // The constants come first, up to a `;`. C# has nothing else.
                        a = if self.lang == Lang::Java { self.after_constants(m, a, b) } else { b };
                    }
                    self.members(m, a, b, Some((&qual, name, !space && word.contains("interface"))));
                }
                at = end.max(start + 1);
                continue;
            }
            if parent.is_none() || valued && open.is_none() {
                if let Some(end) = self.import(m, start, head_end, parent) {
                    at = end;
                    continue;
                }
            }
            if parent.is_some_and(|p| self.import(m, start, head_end, Some(p)).is_some()) {
                at = head_end + 1;
                continue;
            }
            // The end of a member with no block of its own, or of a value that has blocks in it.
            let mut end = block.map_or(k, |b| b.1);
            if valued {
                end = k;
                while end < to && c[end] != b';' {
                    end = if matches!(c[end], b'{' | b'(' | b'[') { close_of(c, end).min(to) } else { end + 1 };
                }
            }
            if block.is_none() || valued {
                end = (end + 1).min(to);
            }
            if let (Some(open), Some((outer, class, open_to_all))) = (open, parent) {
                if let Some((name_at, name)) = self.method_name(start, open, class) {
                    let head_words = &self.code[start..name_at];
                    let exported = head_words.split_whitespace().any(|w| w == "public")
                        || (open_to_all && !head_words.split_whitespace().any(|w| w == "private"));
                    // `=> x` belongs to the body: the head ends with the parameters.
                    let head_end = if valued { close_of(c, open).min(head_end) } else { head_end };
                    m.quiet.push((start, open + 1));
                    m.piece(Decl {
                        kind: "method",
                        name,
                        qual: format!("{outer}.{name}"),
                        parent: Some(outer.to_string()),
                        start,
                        head_end,
                        end,
                        exported,
                    });
                }
            }
            at = end.max(start + 1);
        }
    }

    /// `record P(int x)` and C#'s `class P(int x)`: the bracket belongs to the type.
    fn is_record(&self, before: &str) -> bool {
        let before = &before[..before_generics(before)];
        let mut words = before.split_whitespace().rev().skip(1);
        words.next().is_some_and(|w| matches!(w, "record" | "class" | "struct"))
    }

    /// The name before the `(` at `open`, when the head from `start` declares a method.
    fn method_name(&self, start: usize, open: usize, class: &str) -> Option<(usize, &str)> {
        let c = self.code.as_bytes();
        let mut end = skip_back(c, open);
        if end > start && c[end - 1] == b'>' {
            // C#: Find<T>(…)
            end = start + before_generics(&self.code[start..end]);
            end = skip_back(c, end);
        }
        if end <= start {
            return None;
        }
        let (at, name) = word_before(c, end);
        if at < start || name.is_empty() || name.as_bytes()[0].is_ascii_digit() || self.words().contains(&name) {
            return None;
        }
        // A type stands before the name of a method, and only words before that of a maker.
        let before = self.code[start..at].trim();
        let typed = before.bytes().last().is_some_and(|b| is_word(b) || matches!(b, b'>' | b']' | b'?' | b'*' | b'.'));
        (typed || name == class).then_some((at, name))
    }

    /// `extends A, B implements C` and `: A, B where …`.
    fn bases(&self, m: &mut Maker, qual: &str, from: usize, to: usize) {
        let c = self.code.as_bytes();
        let mut at = from;
        // Past `<T extends X>` and `(int x)`.
        let mut depth = 0i32;
        let mut lists: Vec<(usize, usize)> = Vec::new();
        while at < to {
            let b = c[at];
            match b {
                b'<' | b'(' | b'[' => depth += 1,
                b'>' | b')' | b']' => depth -= 1,
                b':' if depth == 0 && self.lang == Lang::CSharp => lists.push((at + 1, to)),
                _ if depth == 0 && is_word(b) => {
                    let len = c[at..to].iter().take_while(|b| is_word(**b)).count();
                    let word = &self.code[at..at + len];
                    if matches!(word, "extends" | "implements" | "permits" | "where") {
                        if let Some(l) = lists.last_mut() {
                            l.1 = l.1.min(at);
                        }
                        if self.lang == Lang::Java && matches!(word, "extends" | "implements") {
                            lists.push((at + len, to));
                        }
                        if word == "where" {
                            break;
                        }
                    }
                    at += len;
                    continue;
                }
                _ => {}
            }
            at += 1;
        }
        for (a, b) in lists {
            for (off, part) in split_top(&self.code[a..b]) {
                let name = dotted(part);
                let lead = part.len() - part.trim_start().len();
                m.refer_type(qual, name, a + off + lead);
            }
        }
    }

    /// Java: the place after the constants of an enum. A constant's own block holds methods
    /// that belong to no name, so it is passed over.
    fn after_constants(&self, m: &mut Maker, from: usize, to: usize) -> usize {
        let c = self.code.as_bytes();
        let mut k = from;
        while k < to && c[k] != b';' {
            if is_word(c[k]) {
                let len = c[k..to].iter().take_while(|b| is_word(**b)).count();
                m.quiet.push((k, k + len));
                k += len;
            } else {
                k = if matches!(c[k], b'(' | b'{' | b'[') { close_of(c, k).min(to) } else { k + 1 };
            }
        }
        (k + 1).min(to)
    }

    /// `import a.b.C;`, `using A.B;`. Returns the place after it.
    fn import(&self, m: &mut Maker, start: usize, end: usize, parent: Option<(&str, &str, bool)>) -> Option<usize> {
        static JAVA: OnceLock<Regex> = OnceLock::new();
        static USING: OnceLock<Regex> = OnceLock::new();
        let head = &self.code[start..end];
        let from = parent.map_or("", |p| p.0);
        let name = r"[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*";
        if self.lang == Lang::Java {
            let re = JAVA.get_or_init(|| Regex::new(&format!(r"^import\s+(?:static\s+)?({name})(\s*\.\s*\*)?\s*$")).expect("a fixed pattern"));
            let cap = re.captures(head)?;
            let module: String = cap[1].split_whitespace().collect();
            let last = module.rsplit('.').next().unwrap_or(&module).to_string();
            let r = m.refer("import", from, if cap.get(2).is_some() { "*" } else { &last }, start, None);
            r.module = Some(module);
        } else {
            let re = USING.get_or_init(|| {
                Regex::new(&format!(r"^(?:global\s+)?using\s+(?:static\s+)?(?:([A-Za-z_]\w*)\s*=\s*)?(?:global::)?({name})\s*(?:<.*>)?\s*$")).expect("a fixed pattern")
            });
            let cap = re.captures(head)?;
            let module: String = cap[2].split_whitespace().collect();
            let last = module.rsplit('.').next().unwrap_or(&module).to_string();
            let local = cap.get(1).map(|x| x.as_str().to_string());
            let r = m.refer("import", from, if local.is_some() { &last } else { "*" }, start, None);
            r.module = Some(module);
            r.as_name = local;
        }
        m.quiet.push((start, end));
        Some(end + 1)
    }

    /// `boolean ready() {` in a class with no name, or in a method: a type stands before the
    /// name, and a body follows the brackets that open at `open`.
    fn declares(&self, before: usize, open: usize) -> bool {
        let c = self.code.as_bytes();
        let typed = match before.checked_sub(1).map(|k| c[k]) {
            Some(b'>') => !matches!(before.checked_sub(2).map(|k| c[k]), Some(b'=' | b'-')),
            Some(b']' | b'?') => true,
            Some(b) if is_word(b) => {
                let word = word_before(c, before).1;
                word == "void" || word == "int" || !self.words().contains(&word)
            }
            _ => false,
        };
        let after = self.code[close_of(c, open)..].trim_start();
        typed && (after.starts_with('{') || after.starts_with("=>") || after.starts_with("throws "))
    }

    fn calls(&self) -> Vec<(usize, String, Option<String>)> {
        static CALL: OnceLock<Regex> = OnceLock::new();
        static MADE: OnceLock<Regex> = OnceLock::new();
        let re = CALL.get_or_init(|| Regex::new(r"([A-Za-z_$][\w$]*)\s*(?:<[\w\s,.?<>\[\]&]*>)?\s*\(").expect("a fixed pattern"));
        let made = MADE.get_or_init(|| Regex::new(r"\bnew\s+(?:[A-Za-z_]\w*\s*\.\s*)*([A-Za-z_]\w*)\s*(?:<[\w\s,.?<>\[\]]*>)?\s*\{").expect("a fixed pattern"));
        let c = self.code.as_bytes();
        let mut out = Vec::new();
        for cap in re.captures_iter(&self.code) {
            let Some(name) = cap.get(1) else { continue };
            let before = skip_back(c, name.start());
            if self.words().contains(&name.as_str()) || (before > 0 && c[before - 1] == b'@') {
                continue;
            }
            let open = cap.get(0).map_or(name.end(), |x| x.end() - 1);
            if self.declares(before, open) {
                continue;
            }
            out.push((name.start(), name.as_str().to_string(), receiver(c, name.start())));
        }
        if self.lang == Lang::CSharp {
            for name in made.captures_iter(&self.code).filter_map(|cap| cap.get(1)) {
                out.push((name.start(), name.as_str().to_string(), receiver(c, name.start())));
            }
        }
        out
    }
}

fn read_family(path: &str, text: &str, lang: Lang, language: &str) -> Reading {
    let mut m = Maker::new(path, text, lang);
    let family = Family { lang, code: m.code.clone() };
    family.members(&mut m, 0, family.code.len(), None);
    m.calls(family.calls());
    m.done(language)
}

pub fn read_java(path: &str, text: &str) -> Reading {
    read_family(path, text, Lang::Java, "java")
}

pub fn read_csharp(path: &str, text: &str) -> Reading {
    read_family(path, text, Lang::CSharp, "csharp")
}

// ── Go ──────────────────────────────────────────────────────────────────────

const GO_WORDS: &[&str] = &[
    "func", "if", "for", "switch", "select", "return", "go", "defer", "range", "case", "map", "chan", "interface", "struct", "type", "var",
    "const", "import", "package", "append", "cap", "clear", "close", "complex", "copy", "delete", "imag", "len", "make", "max", "min", "new",
    "panic", "print", "println", "real", "recover", "string", "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32",
    "uint64", "uintptr", "float32", "float64", "complex64", "complex128", "byte", "rune", "bool", "error", "any",
];

/// The end of a Go declaration from `at`: its line, with every bracket that opens on it.
fn go_end(code: &[u8], mut at: usize) -> usize {
    while at < code.len() && code[at] != b'\n' {
        at = if matches!(code[at], b'(' | b'[' | b'{') { close_of(code, at) } else { at + 1 };
    }
    at
}

pub fn read_go(path: &str, text: &str) -> Reading {
    static FUNC: OnceLock<Regex> = OnceLock::new();
    static TYPE: OnceLock<Regex> = OnceLock::new();
    static SPEC: OnceLock<Regex> = OnceLock::new();
    static EMBED: OnceLock<Regex> = OnceLock::new();
    static VAR: OnceLock<Regex> = OnceLock::new();
    static CALL: OnceLock<Regex> = OnceLock::new();
    let func = FUNC.get_or_init(|| {
        Regex::new(r"^func\s*(?:\(\s*(?:[A-Za-z_]\w*\s+)?\*?\s*([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*\)\s*)?([A-Za-z_]\w*)\s*[\[(]").expect("a fixed pattern")
    });
    let type_spec = TYPE.get_or_init(|| Regex::new(r"^\s*(?:type\s+)?([A-Za-z_]\w*)\s*(?:\[[^\]\n]+\]\s*)?=?\s*(struct\b|interface\b|\S)").expect("a fixed pattern"));
    let import_spec = SPEC.get_or_init(|| Regex::new(r#"^\s*(?:import\s+)?(?:([A-Za-z_]\w*|\.)\s+)?["`]([^"`\n]+)["`]"#).expect("a fixed pattern"));
    let embed = EMBED.get_or_init(|| Regex::new(r#"^\s*\*?\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?)\s*(?:\[[^\]]*\])?\s*(?:[`"]\s*[`"])?\s*$"#).expect("a fixed pattern"));
    let var_spec = VAR.get_or_init(|| Regex::new(r"^\s*(?:var\s+)?([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)").expect("a fixed pattern"));
    let call = CALL.get_or_init(|| Regex::new(r"([A-Za-z_]\w*)(?:\[[\w\s,.*\[\]]*\])?\(").expect("a fixed pattern"));

    let mut m = Maker::new(path, text, Lang::Go);
    let code = m.code.clone();
    let c = code.as_bytes();
    let capital = |name: &str| name.chars().next().is_some_and(char::is_uppercase);

    let import = |m: &mut Maker, a: usize, b: usize| {
        if let Some(cap) = import_spec.captures(&text[a..b]) {
            let module = cap[2].to_string();
            let last = module.rsplit('/').next().unwrap_or(&module).to_string();
            let alias = cap.get(1).map(|x| x.as_str());
            let r = m.refer("import", "", if alias == Some("_") { "" } else { &last }, a, None);
            r.module = Some(module);
            r.as_name = alias.filter(|x| *x != "_" && *x != ".").map(str::to_string);
        }
        m.quiet.push((a, b));
    };
    let type_at = |m: &mut Maker, a: usize, b: usize| {
        let Some(cap) = type_spec.captures(&code[a..b]) else { return };
        let Some(name) = cap.get(1) else { return };
        let (start, qual) = (a + code[a..b].len() - code[a..b].trim_start().len(), name.as_str().to_string());
        let open = code[a..b].find('{').map(|k| a + k);
        m.piece(Decl {
            kind: "type",
            name: name.as_str(),
            qual: qual.clone(),
            parent: None,
            start,
            head_end: open.unwrap_or(b),
            end: b,
            exported: capital(name.as_str()),
        });
        m.quiet.push((a, b));
        let (Some(open), "struct" | "interface") = (open, &cap[2]) else { return };
        // A type that stands alone on a line of the block is embedded.
        let (mut at, stop) = (open + 1, inside_end(c, open, b));
        while at < stop {
            let end = go_end(c, at).min(stop);
            if let Some(cap) = embed.captures(&code[at..end]) {
                let off = cap.get(1).map_or(0, |x| x.start());
                m.refer_type(&qual, &cap[1], at + off);
            }
            at = end + 1;
        }
    };

    // `var run = func() {…}`: a variable can hold a function, and its value can hold calls.
    let var_at = |m: &mut Maker, a: usize, b: usize| {
        let Some(cap) = var_spec.captures(&code[a..b]) else { return };
        let start = a + cap.get(1).map_or(0, |x| x.start());
        for name in cap[1].split(',').map(str::trim) {
            let (qual, exported) = (name.to_string(), capital(name));
            m.piece(Decl { kind: "variable", name, qual, parent: None, start, head_end: b.min(start + 200), end: b, exported });
        }
    };

    let mut at = 0;
    while at < c.len() {
        let end = go_end(c, at);
        let line = &code[at..end];
        if let Some(cap) = func.captures(line) {
            let recv = cap.get(1).map(|x| x.as_str());
            let name = cap.get(2).map_or("", |x| x.as_str());
            let name_end = at + cap.get(2).map_or(0, |x| x.end());
            // The body is the block that ends the declaration.
            let body = if line.trim_end().ends_with('}') { last_block(c, at, end) } else { end };
            m.quiet.push((at, name_end + 1));
            m.piece(Decl {
                kind: if recv.is_some() { "method" } else { "function" },
                name,
                qual: recv.map_or_else(|| name.to_string(), |r| format!("{r}.{name}")),
                parent: recv.map(str::to_string),
                start: at,
                head_end: body,
                end,
                exported: capital(name),
            });
        } else if let Some(word) = ["import", "type", "var"].into_iter().find(|w| line.starts_with(w)) {
            let rest = line[word.len()..].trim_start();
            let each: &dyn Fn(&mut Maker, usize, usize) = match word {
                "type" => &type_at,
                "var" => &var_at,
                _ => &import,
            };
            if rest.starts_with('(') {
                let mut a = end - rest.len() + 1;
                let stop = inside_end(c, a - 1, close_of(c, a - 1));
                while a < stop {
                    let mut b = go_end(c, a).min(stop);
                    // Two on one line: `import ("a"; "b")`.
                    if let Some(k) = code[a..b].find(';').filter(|_| word == "import") {
                        b = a + k;
                    }
                    each(&mut m, a, b);
                    a = b + 1;
                }
            } else if !rest.is_empty() && !is_word(c[at + word.len()]) {
                each(&mut m, at, end);
            }
        }
        at = end + 1;
    }

    let found = call
        .captures_iter(&code)
        .filter_map(|cap| cap.get(1))
        .filter(|n| n.start() == 0 || !is_word(c[n.start() - 1]))
        .map(|n| (n.start(), n.as_str().to_string(), receiver(c, n.start())))
        .filter(|(_, name, on)| on.is_some() || !GO_WORDS.contains(&name.as_str()))
        .collect();
    m.calls(found);
    m.done("go")
}

/// The start of the last block `{…}` at the top of `from..to`.
fn last_block(code: &[u8], from: usize, to: usize) -> usize {
    let (mut at, mut last) = (from, to);
    while at < to {
        if matches!(code[at], b'(' | b'[' | b'{') {
            if code[at] == b'{' {
                last = at;
            }
            at = close_of(code, at);
        } else {
            at += 1;
        }
    }
    last
}

// ── Ruby ────────────────────────────────────────────────────────────────────

const RUBY_WORDS: &[&str] = &[
    "if", "unless", "while", "until", "case", "when", "in", "then", "else", "elsif", "end", "do", "def", "class", "module", "begin", "rescue",
    "ensure", "return", "yield", "super", "self", "nil", "true", "false", "and", "or", "not", "for", "break", "next", "redo", "retry", "alias",
    "undef", "defined?", "BEGIN", "END", "__method__", "raise", "puts", "lambda", "proc", "require", "require_relative", "load", "autoload",
    "include", "extend", "prepend", "attr_reader", "attr_writer", "attr_accessor", "private", "public", "protected",
];
/// Words that go on with a statement: what follows a name is then no argument of it.
const RUBY_JOINS: &[&str] = &["if", "unless", "while", "until", "and", "or", "then", "rescue", "in", "when", "end"];

struct Open {
    /// The piece this word opened, by its place in `pieces`.
    piece: Option<usize>,
}

pub fn read_ruby(path: &str, text: &str) -> Reading {
    static NAME: OnceLock<Regex> = OnceLock::new();
    static CONST: OnceLock<Regex> = OnceLock::new();
    static CLASS: OnceLock<Regex> = OnceLock::new();
    static REQUIRE: OnceLock<Regex> = OnceLock::new();
    let def_name = NAME.get_or_init(|| Regex::new(r"^\s*(?:(self|[A-Z]\w*)\s*\.\s*)?([A-Za-z_]\w*[?!=]?|[^\s\w(]+)").expect("a fixed pattern"));
    let class_head = CLASS.get_or_init(|| Regex::new(r"^\s*([A-Z]\w*(?:::[A-Z]\w*)*)(?:\s*<\s*(?:::)?([A-Z]\w*(?:::[A-Z]\w*)*))?").expect("a fixed pattern"));
    let constant = CONST.get_or_init(|| Regex::new(r"^(?:::)?([A-Z]\w*(?:::[A-Z]\w*)*)\s*$").expect("a fixed pattern"));
    let require = REQUIRE.get_or_init(|| Regex::new(r##"^\s*\(?\s*['"]([^'"#\n]+)['"]"##).expect("a fixed pattern"));

    let mut m = Maker::new(path, text, Lang::Ruby);
    let code = m.code.clone();
    let c = code.as_bytes();
    let n = c.len();
    let mut stack: Vec<Open> = Vec::new();
    // The classes and modules around: (qual, is it `class << self`).
    let mut around: Vec<(String, bool, usize)> = Vec::new();
    let mut found: Vec<(usize, String, Option<String>)> = Vec::new();
    let mut loop_do = false;
    let mut at = 0;
    while at < n {
        let b = c[at];
        if b == b'\n' || b == b';' {
            loop_do = false;
        }
        if !(is_word(b) && !b.is_ascii_digit()) {
            at += 1;
            if b.is_ascii_digit() {
                while at < n && is_word(c[at]) {
                    at += 1;
                }
            }
            continue;
        }
        let start = at;
        while at < n && is_word(c[at]) {
            at += 1;
        }
        if at < n && matches!(c[at], b'?' | b'!') && c.get(at + 1) != Some(&b'=') {
            at += 1;
        }
        let word = &code[start..at];
        let before = start.checked_sub(1).map_or(b' ', |k| c[k]);
        // :word, @word, $word
        let single = before == b':' && (start < 2 || c[start - 2] != b':');
        if single || matches!(before, b'@' | b'$') {
            continue;
        }
        // word: value
        if c.get(at) == Some(&b':') && c.get(at + 1) != Some(&b':') {
            at += 1;
            continue;
        }
        let on = receiver(c, start);
        let head = skip_back_on_line(c, start);
        let first = head == 0 || matches!(c[head - 1], b'\n' | b';');
        let behind = if first { "" } else { word_before(c, head).1 };
        if on.is_none() {
            // Does this word open a block, or does it stand behind a statement (`x if y`)?
            let leads = first || matches!(c[head - 1], b'=' | b'(' | b'[' | b'{' | b',' | b'|' | b'&' | b'!' | b'+' | b'-' | b'*' | b'<' | b'>' | b'?' | b':') || matches!(behind, "else" | "then" | "do" | "and" | "or" | "not" | "begin" | "ensure" | "when" | "in");
            match word {
                "class" if code[at..].trim_start().starts_with("<<") => {
                    around.push((around.last().map(|a| a.0.clone()).unwrap_or_default(), true, stack.len()));
                    stack.push(Open { piece: None });
                    continue;
                }
                "class" | "module" => {
                    let mut piece = None;
                    if let Some(cap) = class_head.captures(&code[at..]) {
                        let name = cap.get(1).map_or("", |x| x.as_str());
                        let parent = around.last().map(|a| a.0.clone()).filter(|q| !q.is_empty());
                        let qual = parent.as_ref().map_or_else(|| name.to_string(), |p| format!("{p}.{name}"));
                        let line_end = at + code[at..].find('\n').unwrap_or(n - at);
                        let base = cap.get(2).filter(|_| word == "class").map(|x| (at + x.start(), x.as_str().to_string()));
                        m.piece(Decl { kind: "class", name, qual: qual.clone(), parent, start, head_end: line_end, end: line_end, exported: true });
                        piece = Some(m.pieces.len() - 1);
                        if let Some((k, base)) = base {
                            m.refer("extends", &qual, &base, k, None);
                        }
                        around.push((qual, false, stack.len()));
                        at += cap.get(0).map_or(0, |x| x.end());
                    }
                    stack.push(Open { piece });
                    continue;
                }
                "def" => {
                    let Some(cap) = def_name.captures(&code[at..]) else { continue };
                    let own = cap.get(1).is_some() || around.last().is_some_and(|a| a.1);
                    let written = cap.get(2).map_or("", |x| x.as_str());
                    let mut after = at + cap.get(0).map_or(0, |x| x.end());
                    if c.get(after) == Some(&b'(') {
                        after = close_of(c, after);
                    }
                    let line_end = after + code[after.min(n)..].find('\n').unwrap_or(n - after.min(n));
                    let rest = code[after.min(n)..line_end].trim_start();
                    // `def name(x) = value` has no `end`.
                    let endless = rest.starts_with("= ") && !written.ends_with('=');
                    let mut piece = None;
                    if written.bytes().next().is_some_and(is_word) {
                        let name = if own { format!("self.{written}") } else { written.to_string() };
                        let parent = around.last().map(|a| a.0.clone()).filter(|q| !q.is_empty());
                        let qual = parent.as_ref().map_or_else(|| name.clone(), |p| format!("{p}.{name}"));
                        m.piece(Decl {
                            kind: if parent.is_some() { "method" } else { "function" },
                            name: &name,
                            qual,
                            parent,
                            start,
                            head_end: if endless { after } else { line_end },
                            end: line_end,
                            exported: true,
                        });
                        piece = Some(m.pieces.len() - 1);
                    }
                    if !endless {
                        stack.push(Open { piece });
                    }
                    m.quiet.push((start, after.min(n)));
                    at = after.min(n);
                    continue;
                }
                "begin" | "case" | "for" => {
                    stack.push(Open { piece: None });
                    loop_do |= word == "for";
                    continue;
                }
                "while" | "until" | "if" | "unless" => {
                    if leads {
                        stack.push(Open { piece: None });
                        loop_do |= matches!(word, "while" | "until");
                    }
                    continue;
                }
                "do" => {
                    if !std::mem::take(&mut loop_do) {
                        stack.push(Open { piece: None });
                    }
                    continue;
                }
                "end" => {
                    if let Some(open) = stack.pop() {
                        if let Some(k) = open.piece {
                            m.pieces[k].end = at;
                        }
                        while around.last().is_some_and(|a| a.2 >= stack.len()) {
                            around.pop();
                        }
                    }
                    continue;
                }
                "require" | "require_relative" | "load" => {
                    let from = open_qual(&m, &stack);
                    if let Some(cap) = require.captures(&text[at..]) {
                        let beside = word == "require_relative" && !cap[1].starts_with('.');
                        let module = format!("{}{}", if beside { "./" } else { "" }, &cap[1]);
                        // Only require_relative is measured from this file.
                        let r = m.refer("import", &from, if word == "require_relative" { "*" } else { "" }, start, None);
                        r.module = Some(module);
                    }
                    continue;
                }
                "include" | "extend" | "prepend" if first => {
                    let from = around.last().map(|a| a.0.clone()).unwrap_or_default();
                    let line_end = at + code[at..].find('\n').unwrap_or(n - at);
                    for (off, part) in split_top(&code[at..line_end]) {
                        if let Some(name) = constant.captures(part.trim()).and_then(|x| x.get(1)) {
                            m.refer("extends", &from, name.as_str(), at + off, None);
                        }
                    }
                    continue;
                }
                _ => {}
            }
        }
        // What is a call: x.name, name(…), and `name argument` at the start of a statement.
        let next = c.get(at).copied().unwrap_or(b' ');
        let rest = &code[at..at + code[at..].find('\n').unwrap_or(n - at)];
        let gap = rest.len() - rest.trim_start().len();
        let arg = rest.trim_start();
        let constant_name = word.as_bytes()[0].is_ascii_uppercase();
        let set = arg.starts_with('=') && !arg.starts_with("==") && !arg.starts_with("=~");
        let is_call = if on.is_some() {
            !set && (!constant_name || next == b'(')
        } else if RUBY_WORDS.contains(&word) {
            false
        } else if next == b'(' {
            true
        } else {
            // `name argument`, `name { … }`: at the start of a statement or of a value.
            let value = first || matches!(c[head - 1], b'=') || matches!(behind, "return" | "if" | "unless" | "and" | "or" | "not" | "then" | "else");
            value && !constant_name && gap > 0 && (starts_argument(arg) || arg.starts_with('{'))
        };
        if is_call {
            found.push((start, word.to_string(), on));
        }
    }
    // No `end` was found: the piece goes on to the end of the file.
    for k in stack.iter().filter_map(|o| o.piece) {
        m.pieces[k].end = n;
    }
    // Now every end is known, and with it the last line and the body.
    for k in 1..m.pieces.len() {
        let end = m.pieces[k].end;
        let line = m.line_of(end.saturating_sub(1));
        let p = &mut m.pieces[k];
        p.end_line = line;
        p.body = sha256(&text.as_bytes()[p.start..end]);
    }
    m.calls(found);
    m.done("ruby")
}

fn open_qual(m: &Maker, stack: &[Open]) -> String {
    stack.iter().rev().find_map(|o| o.piece).map(|k| m.pieces[k].qual.clone()).unwrap_or_default()
}

fn skip_back_on_line(code: &[u8], mut at: usize) -> usize {
    while at > 0 && matches!(code[at - 1], b' ' | b'\t' | b'\r') {
        at -= 1;
    }
    at
}

fn starts_argument(arg: &str) -> bool {
    let b = arg.as_bytes();
    let Some(first) = b.first() else { return false };
    let next = b.get(1).copied().unwrap_or(b' ');
    match first {
        b'"' | b'\'' | b'`' | b'@' | b'$' => true,
        b':' => next != b' ',
        b'*' | b'&' | b'-' | b'[' => next != b' ' && next != b'=' && next != b'&' && next != b'*',
        first if is_word(*first) => {
            let word = &arg[..b.iter().take_while(|x| is_word(**x)).count()];
            word == "do" || !RUBY_JOINS.contains(&word)
        }
        _ => false,
    }
}
