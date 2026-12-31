use crate::reader::file_piece;
use crate::reader::span::{blank, piece_end, Code, Shape};
use crate::types::{Piece, Reading, Ref};
use crate::types::sha256_bytes as sha256;
use regex::Regex;
use std::sync::OnceLock;

/// Helper to compute 1-based line offsets for a text buffer.
pub(super) fn line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (i, b) in text.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

fn line_at_offset(starts: &[usize], offset: usize) -> usize {
    match starts.binary_search(&offset) {
        Ok(idx) => idx + 1,
        Err(idx) => idx.max(1),
    }
}

fn clip_sig(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() > 200 {
        let mut end = 200;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        trimmed[..end].to_string()
    } else {
        trimmed.to_string()
    }
}

pub(super) fn enclosing_piece(pieces: &[Piece], line_no: usize) -> String {
    pieces
        .iter()
        .rev()
        .find(|p| p.kind != "file" && line_no >= p.line && line_no <= p.end_line)
        .map(|p| p.qual.clone())
        .unwrap_or_default()
}

/// The part of a declaration line after its parameters: the body of a function that is written
/// on one line, or None when the body starts on a later line.
fn body_on_the_same_line(line: &str) -> Option<&str> {
    let mut depth = 0i32;
    let open = line.find('(')?;
    for (i, c) in line[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            let rest = &line[open + i + 1..];
            return rest.find(['{', ':']).map(|at| &rest[at + 1..]);
        }
    }
    None
}

/// Extract generic calls, HTTP calls, routes, SQL queries, events, and env/config key refs.
/// `calls`: false when the reader finds the calls itself.
pub(super) fn extract_common_refs(text: &str, pieces: &[Piece], refs: &mut Vec<Ref>, calls: bool) {
    static RE_CALL: OnceLock<Regex> = OnceLock::new();
    static RE_HTTP: OnceLock<Regex> = OnceLock::new();
    static RE_ROUTE: OnceLock<Regex> = OnceLock::new();
    static RE_SQL: OnceLock<Regex> = OnceLock::new();
    static RE_EMIT: OnceLock<Regex> = OnceLock::new();
    static RE_ON: OnceLock<Regex> = OnceLock::new();
    static RE_ENV: OnceLock<Regex> = OnceLock::new();

    let re_call = RE_CALL
        .get_or_init(|| Regex::new(r"(?:([A-Za-z_$][\w$]*)\.)?([A-Za-z_$][\w$]*)\s*\(").unwrap());
    let re_http = RE_HTTP.get_or_init(|| {
        Regex::new(r#"(?:fetch|axios\.(?:get|post|put|patch|delete)|http\.(?:get|post|put|delete)|requests\.(?:get|post|put|delete))\s*\(\s*['"`]([^'"`\s]+)['"`]"#).unwrap()
    });
    let re_route = RE_ROUTE.get_or_init(|| {
        Regex::new(r#"(?:app|router)\.(get|post|put|patch|delete|use)\s*\(\s*['"`]([^'"`\s]+)['"`]\s*,\s*([A-Za-z_$][\w$.]*)"#).unwrap()
    });
    let re_sql = RE_SQL.get_or_init(|| {
        Regex::new(r"(?i)\b(?:FROM|JOIN|INTO|UPDATE|TABLE)\s+([A-Za-z_][A-Za-z0-9_]*)\b").unwrap()
    });
    let re_emit = RE_EMIT.get_or_init(|| {
        Regex::new(r#"\.(?:emit|publish|dispatch)\s*\(\s*['"`]([^'"`]+)['"`]"#).unwrap()
    });
    let re_on = RE_ON.get_or_init(|| {
        Regex::new(r#"\.(?:on|once|subscribe|addEventListener)\s*\(\s*['"`]([^'"`]+)['"`]"#)
            .unwrap()
    });
    let re_env = RE_ENV.get_or_init(|| {
        Regex::new(r#"(?:process\.env\.([A-Z][A-Z0-9_]{2,})|os\.(?:environ\.get|getenv)\s*\(\s*['"]([A-Z][A-Z0-9_]{2,})['"]|std::env::var\s*\(\s*"([A-Z][A-Z0-9_]{2,})")"#).unwrap()
    });

    const KEYWORDS: &[&str] = &[
        "if", "else", "for", "while", "switch", "catch", "function", "return", "typeof", "new",
        "await", "import", "export", "class", "def", "fn", "match", "loop", "func", "print",
        "println", "console", "super", "this", "self", "len", "str", "int", "float", "bool",
        "vec", "Some", "None", "Ok", "Err",
    ];

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('*')
            || trimmed.starts_with("/*")
        {
            continue;
        }
        let from = enclosing_piece(pieces, line_no);

        for cap in re_http.captures_iter(line) {
            refs.push(Ref {
                kind: "http-call".to_string(),
                from: from.clone(),
                name: cap[1].to_string(),
                module: None,
                line: line_no,
                text: clip_sig(trimmed),
                as_name: None,
                on: None,
                re: false,
            });
        }
        for cap in re_route.captures_iter(line) {
            let method = cap[1].to_ascii_uppercase();
            let route_path = format!("{method} {}", &cap[2]);
            let handler = cap[3].to_string();
            refs.push(Ref {
                kind: "route".to_string(),
                from: from.clone(),
                name: route_path,
                module: Some(handler),
                line: line_no,
                text: clip_sig(trimmed),
                as_name: None,
                on: None,
                re: false,
            });
        }
        if trimmed.contains("SELECT ")
            || trimmed.contains("INSERT ")
            || trimmed.contains("UPDATE ")
            || trimmed.contains("DELETE ")
            || trimmed.contains("CREATE TABLE")
            || trimmed.contains("select ")
            || trimmed.contains("insert ")
        {
            for cap in re_sql.captures_iter(line) {
                let tbl = cap[1].to_string();
                if tbl.len() >= 2 && !tbl.eq_ignore_ascii_case("SELECT") {
                    refs.push(Ref {
                        kind: "sql".to_string(),
                        from: from.clone(),
                        name: tbl,
                        module: None,
                        line: line_no,
                        text: clip_sig(trimmed),
                        as_name: None,
                        on: None,
                        re: false,
                    });
                }
            }
        }
        for cap in re_emit.captures_iter(line) {
            refs.push(Ref {
                kind: "event-emit".to_string(),
                from: from.clone(),
                name: cap[1].to_string(),
                module: None,
                line: line_no,
                text: clip_sig(trimmed),
                as_name: None,
                on: None,
                re: false,
            });
        }
        for cap in re_on.captures_iter(line) {
            refs.push(Ref {
                kind: "event-on".to_string(),
                from: from.clone(),
                name: cap[1].to_string(),
                module: None,
                line: line_no,
                text: clip_sig(trimmed),
                as_name: None,
                on: None,
                re: false,
            });
        }
        for cap in re_env.captures_iter(line) {
            let key = cap
                .get(1)
                .or_else(|| cap.get(2))
                .or_else(|| cap.get(3))
                .map(|m| m.as_str().to_string())
                .unwrap_or_default();
            if !key.is_empty() {
                refs.push(Ref {
                    kind: "key-read".to_string(),
                    from: from.clone(),
                    name: key,
                    module: None,
                    line: line_no,
                    text: clip_sig(trimmed),
                    as_name: None,
                    on: None,
                    re: false,
                });
            }
        }

        if !calls {
            continue;
        }
        // The declaration itself is not a call. A body on the same line may hold calls.
        let is_decl = trimmed.starts_with("function ")
            || trimmed.starts_with("export function ")
            || trimmed.starts_with("export async function ")
            || trimmed.starts_with("async function ")
            || trimmed.starts_with("def ")
            || trimmed.starts_with("async def ")
            || trimmed.starts_with("fn ")
            || trimmed.starts_with("pub fn ")
            || trimmed.starts_with("pub async fn ")
            || trimmed.starts_with("func ")
            || trimmed.starts_with("class ");
        let code = if is_decl { body_on_the_same_line(line) } else { Some(line) };
        if let Some(code) = code {
            for cap in re_call.captures_iter(code) {
                let on = cap.get(1).map(|m| m.as_str().to_string());
                let name = cap[2].to_string();
                if KEYWORDS.contains(&name.as_str()) {
                    continue;
                }
                if name == from || from.ends_with(&format!(".{name}")) {
                    continue;
                }
                refs.push(Ref {
                    kind: "call".to_string(),
                    from: from.clone(),
                    name,
                    module: None,
                    line: line_no,
                    text: clip_sig(trimmed),
                    as_name: None,
                    on,
                    re: false,
                });
            }
        }
    }
}

/// The imports of JavaScript and TypeScript, over as many lines as they are written, and the
/// lines on which a whole statement stands. `code` is the text with comments and strings blank, so
/// an import in a comment or a template is not taken for one. The name of an import is `*` for
/// the whole file and `default` for its default; `re` marks a name that is handed on
/// (`export { a } from "./b"`).
fn script_imports(text: &str, code: &[u8], starts: &[usize]) -> (Vec<Ref>, Vec<(usize, usize)>) {
    static RE_STATEMENT: OnceLock<regex::bytes::Regex> = OnceLock::new();
    static RE_LATER: OnceLock<regex::bytes::Regex> = OnceLock::new();
    let re_statement = RE_STATEMENT.get_or_init(|| {
        regex::bytes::Regex::new(r#"(?m)(?:^|;)[ \t]*(import|export)\b((?:[^'"`;()=]*[\s}*])?from\s*|\s*)(['"])"#).unwrap()
    });
    let re_later = RE_LATER.get_or_init(|| regex::bytes::Regex::new(r#"\bimport\s*\(\s*(['"])"#).unwrap());
    // The text between the quote at `open` and the one that closes it.
    let quoted = |open: usize| {
        let len = code[open + 1..].iter().position(|b| *b == code[open])?;
        let module = text.get(open + 1..open + 1 + len)?;
        (!module.is_empty() && !module.contains('\n')).then_some((module, open + 1 + len))
    };
    let (mut refs, mut lines) = (Vec::new(), Vec::new());
    let take = |refs: &mut Vec<Ref>, at: usize, end: usize, module: &str, name: &str, local: Option<&str>, re: bool| {
        refs.push(Ref {
            kind: "import".to_string(),
            from: String::new(),
            name: name.to_string(),
            module: Some(module.to_string()),
            line: line_at_offset(starts, at),
            text: clip_sig(&text[at..end].split_whitespace().collect::<Vec<_>>().join(" ")),
            as_name: local.filter(|l| *l != name).map(ToString::to_string),
            on: None,
            re,
        });
    };
    for cap in re_statement.captures_iter(code) {
        let (at, open) = (cap.get(1).map_or(0, |m| m.start()), cap.get(3).map_or(0, |m| m.start()));
        let Some((module, close)) = quoted(open) else { continue };
        let re = &cap[1] == b"export";
        let what = String::from_utf8_lossy(&cap[2]);
        let what = what.trim().strip_suffix("from").unwrap_or("").trim();
        if re && what.is_empty() {
            continue;
        }
        let end = close + 1;
        lines.push((line_at_offset(starts, at), line_at_offset(starts, close)));
        // `import type { A }`. In `import type from "./a"` the word is a name.
        let what = match what.strip_prefix("type") {
            Some(rest) if rest.starts_with(|c: char| c.is_whitespace() || c == '{' || c == '*') => rest.trim(),
            _ => what,
        };
        let before = refs.len();
        let (whole, list) = what.split_once('{').map_or((what, ""), |(a, b)| (a, b.trim_end_matches('}')));
        for part in whole.split(',') {
            match part.split_whitespace().collect::<Vec<_>>()[..] {
                ["*", "as", local] => take(&mut refs, at, end, module, "*", Some(local), re),
                ["*"] => take(&mut refs, at, end, module, "*", None, re),
                [local] => take(&mut refs, at, end, module, "default", Some(local), re),
                _ => {}
            }
        }
        for part in list.split(',') {
            match part.split_whitespace().collect::<Vec<_>>()[..] {
                [name] | ["type", name] => take(&mut refs, at, end, module, name, None, re),
                [name, "as", local] | ["type", name, "as", local] => take(&mut refs, at, end, module, name, Some(local), re),
                _ => {}
            }
        }
        // `import "./a"` and `import {} from "./a"` take no name.
        if refs.len() == before {
            take(&mut refs, at, end, module, "", None, false);
        }
    }
    for cap in re_later.captures_iter(code) {
        let (at, open) = (cap.get(0).map_or(0, |m| m.start()), cap.get(1).map_or(0, |m| m.start()));
        if let Some((module, close)) = quoted(open) {
            take(&mut refs, at, close + 1, module, "*", None, false);
        }
    }
    (refs, lines)
}

pub fn read_js_ts(path: &str, text: &str, language: &str) -> Reading {
    static RE_REQUIRE: OnceLock<Regex> = OnceLock::new();
    static RE_FN: OnceLock<Regex> = OnceLock::new();
    static RE_ARROW: OnceLock<Regex> = OnceLock::new();
    static RE_CLASS: OnceLock<Regex> = OnceLock::new();
    static RE_METHOD: OnceLock<Regex> = OnceLock::new();
    static RE_TYPE: OnceLock<Regex> = OnceLock::new();
    static RE_VAR: OnceLock<Regex> = OnceLock::new();

    let re_require = RE_REQUIRE.get_or_init(|| {
        Regex::new(r#"^\s*(?:const|let|var|import)\s+(?:\{([^}]+)\}|([A-Za-z_$][\w$]*))\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)"#).unwrap()
    });
    let re_fn = RE_FN.get_or_init(|| {
        Regex::new(r"^\s*(export\s+(?:default\s+)?)?(async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*(\([^)]*\)(?:\s*:\s*[^\{]+)?)").unwrap()
    });
    let re_arrow = RE_ARROW.get_or_init(|| {
        Regex::new(r"^\s*(export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(async\s+)?(\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::\s*[^=]+)?=>").unwrap()
    });
    let re_class = RE_CLASS.get_or_init(|| {
        Regex::new(r"^\s*(export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)(?:\s+extends\s+([A-Za-z_$][\w$.]*))?").unwrap()
    });
    let re_method = RE_METHOD.get_or_init(|| {
        Regex::new(r"^\s{2,}(?:public\s+|private\s+|protected\s+|static\s+|async\s+|get\s+|set\s+)*([A-Za-z_$][\w$]*)\s*(\([^)]*\))\s*(?::\s*[^\{]+)?\{").unwrap()
    });
    let re_type = RE_TYPE.get_or_init(|| {
        Regex::new(r"^\s*(export\s+)?(?:interface|type|enum)\s+([A-Za-z_$][\w$]*)").unwrap()
    });
    let re_var = RE_VAR.get_or_init(|| {
        Regex::new(r"^\s*(export\s+)(?:const|let|var)\s+([A-Z_][A-Z0-9_]{1,}|[A-Za-z_$][\w$]*)\s*=").unwrap()
    });

    let bytes = text.as_bytes();
    let code = blank(text, Code::Js);
    let starts = line_starts(text);
    let mut pieces = vec![file_piece(path, text)];
    let (mut refs, import_lines) = script_imports(text, &code, &starts);
    let mut class_stack: Vec<(String, usize)> = Vec::new(); // (class_name, end_line)

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let offset = starts[idx];
        let trimmed = line.trim();

        while let Some((_, end_l)) = class_stack.last() {
            if line_no > *end_l {
                class_stack.pop();
            } else {
                break;
            }
        }

        // The lines of an import statement declare nothing.
        if import_lines.iter().any(|(from, to)| (*from..=*to).contains(&line_no)) {
            continue;
        }
        if let Some(cap) = re_require.captures(line) {
            let module = cap[3].to_string();
            let name = cap
                .get(2)
                .or_else(|| cap.get(1))
                .map(|m| m.as_str().trim().to_string())
                .unwrap_or_default();
            refs.push(Ref {
                kind: "import".to_string(),
                from: String::new(),
                name,
                module: Some(module),
                line: line_no,
                text: clip_sig(trimmed),
                as_name: None,
                on: None,
                re: false,
            });
            continue;
        }

        if let Some(cap) = re_class.captures(line) {
            let exported = cap.get(1).is_some();
            let name = cap[2].to_string();
            let end = piece_end(&code, offset, Shape::Block);
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            pieces.push(Piece {
                kind: "class".to_string(),
                name: name.clone(),
                qual: name.clone(),
                parent: None,
                start: offset,
                end,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed.trim_end_matches('{')),
                body: sha256(&bytes[offset..end]),
                exported,
            });
            if let Some(base) = cap.get(3) {
                refs.push(Ref {
                    kind: "extends".to_string(),
                    from: name.clone(),
                    name: base.as_str().to_string(),
                    module: None,
                    line: line_no,
                    text: clip_sig(trimmed),
                    as_name: None,
                    on: None,
                    re: false,
                });
            }
            class_stack.push((name, end_line));
            continue;
        }

        if let Some(cap) = re_fn.captures(line) {
            let exported = cap.get(1).is_some();
            let name = cap[3].to_string();
            let end = piece_end(&code, offset, Shape::Block);
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            pieces.push(Piece {
                kind: "function".to_string(),
                name: name.clone(),
                qual: name,
                parent: None,
                start: offset,
                end,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed.trim_end_matches('{')),
                body: sha256(&bytes[offset..end]),
                exported,
            });
            continue;
        }

        if let Some(cap) = re_arrow.captures(line) {
            let exported = cap.get(1).is_some();
            let name = cap[2].to_string();
            let end = piece_end(&code, offset, Shape::Statement);
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            pieces.push(Piece {
                kind: "function".to_string(),
                name: name.clone(),
                qual: name,
                parent: None,
                start: offset,
                end,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed.trim_end_matches('{')),
                body: sha256(&bytes[offset..end]),
                exported,
            });
            continue;
        }

        if let Some((cls, _)) = class_stack.last() {
            if let Some(cap) = re_method.captures(line) {
                let name = cap[1].to_string();
                if !matches!(
                    name.as_str(),
                    "if" | "for" | "while" | "switch" | "catch" | "return"
                ) {
                    let end = piece_end(&code, offset, Shape::Block);
                    let end_line = line_at_offset(&starts, end.saturating_sub(1));
                    let qual = format!("{cls}.{name}");
                    pieces.push(Piece {
                        kind: "method".to_string(),
                        name,
                        qual,
                        parent: Some(cls.clone()),
                        start: offset,
                        end,
                        line: line_no,
                        end_line,
                        sig: clip_sig(trimmed.trim_end_matches('{')),
                        body: sha256(&bytes[offset..end]),
                        exported: true,
                    });
                    continue;
                }
            }
        }

        if let Some(cap) = re_type.captures(line) {
            let exported = cap.get(1).is_some();
            let name = cap[2].to_string();
            let alias = trimmed.trim_start_matches("export ").trim_start().starts_with("type ");
            let end = piece_end(&code, offset, if alias { Shape::Statement } else { Shape::Block });
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            pieces.push(Piece {
                kind: "type".to_string(),
                name: name.clone(),
                qual: name,
                parent: None,
                start: offset,
                end,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed.trim_end_matches('{')),
                body: sha256(&bytes[offset..end]),
                exported,
            });
            continue;
        }

        if let Some(cap) = re_var.captures(line) {
            let name = cap[2].to_string();
            let end = piece_end(&code, offset, Shape::Statement);
            pieces.push(Piece {
                kind: "variable".to_string(),
                name: name.clone(),
                qual: name,
                parent: None,
                start: offset,
                end,
                line: line_no,
                end_line: line_at_offset(&starts, end.saturating_sub(1)),
                sig: clip_sig(trimmed),
                body: sha256(&bytes[offset..end]),
                exported: true,
            });
        }
    }

    extract_common_refs(text, &pieces, &mut refs, true);
    super::sql::embedded_tables(text, &mut pieces, &mut refs);
    Reading {
        language: Some(language.to_string()),
        pieces,
        refs,
        keys: serde_json::Value::Object(Default::default()),
        problems: Vec::new(),
    }
}

/// For each line of a Python text: does it start inside a string over several lines?
fn lines_in_long_strings(text: &str, lines: usize) -> Vec<bool> {
    let b = text.as_bytes();
    let mut out = vec![false];
    let mut long: Option<&[u8]> = None;
    let mut i = 0;
    while i < b.len() {
        match (long, b[i]) {
            (_, b'\n') => out.push(long.is_some()),
            (Some(_), b'\\') if b.get(i + 1) != Some(&b'\n') => i += 1,
            (Some(q), _) if b[i..].starts_with(q) => {
                long = None;
                i += 2;
            }
            (None, b'#') => {
                i += b[i..].iter().position(|c| *c == b'\n').unwrap_or(b.len() - i);
                continue;
            }
            (None, b'"' | b'\'') => {
                let q = if b[i] == b'"' { &b"\"\"\""[..] } else { &b"'''"[..] };
                if b[i..].starts_with(q) {
                    long = Some(q);
                    i += 2;
                } else {
                    let mut at = i + 1;
                    while at < b.len() && b[at] != b[i] && b[at] != b'\n' {
                        at += if b[at] == b'\\' && b.get(at + 1) != Some(&b'\n') { 2 } else { 1 };
                    }
                    i = if b.get(at) == Some(&b'\n') { at - 1 } else { at };
                }
            }
            _ => {}
        }
        i += 1;
    }
    out.resize(lines.max(out.len()), false);
    out
}

pub fn read_python(path: &str, text: &str) -> Reading {
    static RE_IMPORT: OnceLock<Regex> = OnceLock::new();
    static RE_FROM: OnceLock<Regex> = OnceLock::new();
    static RE_CLASS: OnceLock<Regex> = OnceLock::new();
    static RE_DEF: OnceLock<Regex> = OnceLock::new();

    let re_import = RE_IMPORT.get_or_init(|| Regex::new(r"^\s*import\s+([A-Za-z_][\w.]*)").unwrap());
    let re_from = RE_FROM
        .get_or_init(|| Regex::new(r"^\s*from\s+([A-Za-z_.][\w.]*)\s+import\s+(.+)$").unwrap());
    let re_class = RE_CLASS
        .get_or_init(|| Regex::new(r"^(\s*)class\s+([A-Za-z_]\w*)(?:\(([^)]*)\))?\s*:").unwrap());
    let re_def = RE_DEF.get_or_init(|| {
        Regex::new(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*(\([^)]*\)(?:\s*->\s*[^:]+)?)\s*:")
            .unwrap()
    });

    let lines: Vec<&str> = text.lines().collect();
    let starts = line_starts(text);
    let bytes = text.as_bytes();
    let mut pieces = vec![file_piece(path, text)];
    let mut refs = Vec::new();
    let mut class_stack: Vec<(String, usize, usize)> = Vec::new(); // (name, indent, end_line)

    let in_text = lines_in_long_strings(text, lines.len());
    let find_indent_end = |start_idx: usize, base_indent: usize| -> (usize, usize) {
        let mut end_idx = start_idx;
        for (j, l) in lines.iter().enumerate().skip(start_idx + 1) {
            if l.trim().is_empty() || (l.trim().starts_with('#') && !in_text[j]) {
                continue;
            }
            // A line inside a string over several lines has no indentation of its own.
            if in_text[j] {
                end_idx = j;
                continue;
            }
            let ind = l.len() - l.trim_start().len();
            if ind <= base_indent {
                break;
            }
            end_idx = j;
        }
        let end_byte = if end_idx + 1 < starts.len() {
            starts[end_idx + 1]
        } else {
            bytes.len()
        };
        (end_idx + 1, end_byte)
    };

    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let offset = starts[idx];
        let trimmed = line.trim();

        while let Some((_, _, end_l)) = class_stack.last() {
            if line_no > *end_l {
                class_stack.pop();
            } else {
                break;
            }
        }

        if let Some(cap) = re_from.captures(line) {
            let module = cap[1].to_string();
            for item in cap[2].split(',') {
                let item = item.trim();
                if item.is_empty() {
                    continue;
                }
                let (orig, alias) = if let Some((a, b)) = item.split_once(" as ") {
                    (a.trim().to_string(), Some(b.trim().to_string()))
                } else {
                    (item.to_string(), None)
                };
                refs.push(Ref {
                    kind: "import".to_string(),
                    from: String::new(),
                    name: orig,
                    module: Some(module.clone()),
                    line: line_no,
                    text: clip_sig(trimmed),
                    as_name: alias,
                    on: None,
                    re: false,
                });
            }
            continue;
        }
        if let Some(cap) = re_import.captures(line) {
            refs.push(Ref {
                kind: "import".to_string(),
                from: String::new(),
                name: cap[1].to_string(),
                module: Some(cap[1].to_string()),
                line: line_no,
                text: clip_sig(trimmed),
                as_name: None,
                on: None,
                re: false,
            });
            continue;
        }
        if let Some(cap) = re_class.captures(line) {
            let indent = cap[1].len();
            let name = cap[2].to_string();
            let (end_line, end_byte) = find_indent_end(idx, indent);
            pieces.push(Piece {
                kind: "class".to_string(),
                name: name.clone(),
                qual: name.clone(),
                parent: None,
                start: offset,
                end: end_byte,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed),
                body: sha256(&bytes[offset..end_byte]),
                exported: !name.starts_with('_'),
            });
            if let Some(bases) = cap.get(3) {
                for b in bases.as_str().split(',') {
                    let b = b.trim();
                    if !b.is_empty() && b != "object" {
                        refs.push(Ref {
                            kind: "extends".to_string(),
                            from: name.clone(),
                            name: b.to_string(),
                            module: None,
                            line: line_no,
                            text: clip_sig(trimmed),
                            as_name: None,
                            on: None,
                            re: false,
                        });
                    }
                }
            }
            class_stack.push((name, indent, end_line));
            continue;
        }
        if let Some(cap) = re_def.captures(line) {
            let indent = cap[1].len();
            let name = cap[2].to_string();
            let (end_line, end_byte) = find_indent_end(idx, indent);
            let parent = class_stack
                .last()
                .filter(|(_, ci, _)| indent > *ci)
                .map(|(cn, _, _)| cn.clone());
            let (kind, qual) = match &parent {
                Some(cls) => ("method".to_string(), format!("{cls}.{name}")),
                None => ("function".to_string(), name.clone()),
            };
            pieces.push(Piece {
                kind,
                name: name.clone(),
                qual,
                parent,
                start: offset,
                end: end_byte,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed),
                body: sha256(&bytes[offset..end_byte]),
                exported: !name.starts_with('_'),
            });
        }
    }

    extract_common_refs(text, &pieces, &mut refs, true);
    super::sql::embedded_tables(text, &mut pieces, &mut refs);
    Reading {
        language: Some("python".to_string()),
        pieces,
        refs,
        keys: serde_json::Value::Object(Default::default()),
        problems: Vec::new(),
    }
}

/// The paths that a Rust `use` names, each with the name it gets here:
/// `a::{b, c::{self, d as e}}` is `a::b`, `a::c` and `a::c::d` (here: `e`).
fn use_paths(before: &str, tree: &str, depth: usize, out: &mut Vec<(String, Option<String>)>) {
    let tree = tree.trim();
    if tree.is_empty() || depth > 20 {
        return;
    }
    if let Some((head, list)) = tree.split_once('{') {
        let before = format!("{before}{}", head.split_whitespace().collect::<String>());
        let list = list.trim_end().strip_suffix('}').unwrap_or(list);
        let (mut open, mut from) = (0usize, 0);
        for (i, c) in list.char_indices() {
            match c {
                '{' => open += 1,
                '}' => open = open.saturating_sub(1),
                ',' if open == 0 => {
                    use_paths(&before, &list[from..i], depth + 1, out);
                    from = i + 1;
                }
                _ => {}
            }
        }
        return use_paths(&before, &list[from..], depth + 1, out);
    }
    let mut words = tree.split_whitespace();
    let path = words.by_ref().take_while(|w| *w != "as").collect::<String>();
    let as_name = words.next().map(str::to_string);
    match path.as_str() {
        "self" => out.push((before.trim_end_matches("::").to_string(), as_name)),
        _ => out.push((format!("{before}{path}"), as_name)),
    }
}

pub fn read_rust(path: &str, text: &str) -> Reading {
    static RE_USE: OnceLock<regex::bytes::Regex> = OnceLock::new();
    static RE_FN: OnceLock<Regex> = OnceLock::new();
    static RE_TYPE: OnceLock<Regex> = OnceLock::new();
    static RE_IMPL: OnceLock<Regex> = OnceLock::new();

    let re_use = RE_USE.get_or_init(|| regex::bytes::Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]+);").unwrap());
    let re_fn = RE_FN.get_or_init(|| {
        Regex::new(r"^\s*(pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_]\w*)")
            .unwrap()
    });
    let re_type = RE_TYPE.get_or_init(|| {
        Regex::new(r"^\s*(pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait|type)\s+([A-Za-z_]\w*)")
            .unwrap()
    });
    let re_impl = RE_IMPL.get_or_init(|| {
        Regex::new(r"^\s*impl(?:<[^>]*>)?\s+(?:[A-Za-z_][\w:]*\s+for\s+)?([A-Za-z_]\w*)").unwrap()
    });

    let bytes = text.as_bytes();
    let code = blank(text, Code::Rust);
    let starts = line_starts(text);
    let mut pieces = vec![file_piece(path, text)];
    let mut refs = Vec::new();
    let mut impl_stack: Vec<(String, usize)> = Vec::new();

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let offset = starts[idx];
        let trimmed = line.trim();

        while let Some((_, end_l)) = impl_stack.last() {
            if line_no > *end_l {
                impl_stack.pop();
            } else {
                break;
            }
        }

        // An import runs up to its `;`, over as many lines as it is written.
        if let Some(cap) = (trimmed.starts_with("use") || trimmed.starts_with("pub")).then(|| re_use.captures(&code[offset..])).flatten() {
            let tree = String::from_utf8_lossy(&cap[1]);
            let mut paths = Vec::new();
            use_paths("", &tree, 0, &mut paths);
            for (module, as_name) in paths {
                refs.push(Ref {
                    kind: "import".to_string(),
                    from: String::new(),
                    name: module.rsplit("::").next().unwrap_or(&module).to_string(),
                    module: Some(module),
                    line: line_no,
                    text: clip_sig(trimmed),
                    as_name,
                    on: None,
                    re: false,
                });
            }
            continue;
        }
        if let Some(cap) = re_impl.captures(line) {
            let end = piece_end(&code, offset, Shape::Block);
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            impl_stack.push((cap[1].to_string(), end_line));
            continue;
        }
        if let Some(cap) = re_type.captures(line) {
            let exported = cap.get(1).is_some();
            let name = cap[2].to_string();
            let end = piece_end(&code, offset, Shape::Block);
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            pieces.push(Piece {
                kind: "type".to_string(),
                name: name.clone(),
                qual: name,
                parent: None,
                start: offset,
                end,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed.trim_end_matches('{')),
                body: sha256(&bytes[offset..end]),
                exported,
            });
            continue;
        }
        if let Some(cap) = re_fn.captures(line) {
            let exported = cap.get(1).is_some();
            let name = cap[2].to_string();
            let end = piece_end(&code, offset, Shape::Block);
            let end_line = line_at_offset(&starts, end.saturating_sub(1));
            let parent = impl_stack.last().map(|(t, _)| t.clone());
            let (kind, qual) = match &parent {
                Some(t) => ("method".to_string(), format!("{t}.{name}")),
                None => ("function".to_string(), name.clone()),
            };
            pieces.push(Piece {
                kind,
                name,
                qual,
                parent,
                start: offset,
                end,
                line: line_no,
                end_line,
                sig: clip_sig(trimmed.trim_end_matches('{')),
                body: sha256(&bytes[offset..end]),
                exported,
            });
        }
    }

    extract_common_refs(text, &pieces, &mut refs, true);
    super::sql::embedded_tables(text, &mut pieces, &mut refs);
    Reading {
        language: Some("rust".to_string()),
        pieces,
        refs,
        keys: serde_json::Value::Object(Default::default()),
        problems: Vec::new(),
    }
}
