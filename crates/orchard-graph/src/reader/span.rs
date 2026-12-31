//! Where a piece of JavaScript, TypeScript, CSS or Rust ends.
//!
//! The text is first copied with every comment and the inside of every string, template and
//! regular expression made blank, byte for byte as long as the text. The end is then found in
//! that copy, so a bracket in a string or a comment is never taken for code, and a bracket in the
//! parameters (`(store, opts = {})`) is never taken for the body.

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Code {
    Js,
    Css,
    Rust,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Shape {
    /// A function, a class, a struct: it ends with its block, or at a `;` before any block.
    Block,
    /// `const x = …`, `type X = …`: it ends where the statement ends.
    Statement,
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// Does a `/` that follows this code start a regular expression, and not a division?
fn regex_follows(done: &[u8]) -> bool {
    let Some(at) = done.iter().rposition(|b| !b.is_ascii_whitespace()) else { return true };
    let last = done[at];
    if is_word(last) {
        let from = done[..=at].iter().rposition(|b| !is_word(*b)).map_or(0, |i| i + 1);
        return matches!(&done[from..=at], b"return" | b"typeof" | b"case" | b"in" | b"of" | b"do" | b"else" | b"void" | b"delete" | b"yield" | b"await" | b"new" | b"throw");
    }
    // After `<` stands the end of a tag: `</p>`.
    !matches!(last, b')' | b']' | b'}' | b'"' | b'\'' | b'`' | b'<')
}

/// The text with comments and the inside of strings made blank. Line ends stay.
pub(super) fn blank(text: &str, code: Code) -> Vec<u8> {
    let b = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    // For each open `${` of a template: how many `{` are open in it.
    let mut holes: Vec<usize> = Vec::new();
    let wipe = |out: &mut Vec<u8>, to: usize| {
        let to = to.min(b.len());
        let from = out.len();
        out.extend(b[from..to].iter().map(|c| if *c == b'\n' { b'\n' } else { b' ' }));
    };
    // The end of the line that `from` stands in. It is kept, since a packed file is one long line.
    let known = std::cell::Cell::new((1, 0));
    let line_end = |from: usize| {
        let (start, end) = known.get();
        if (start..=end).contains(&from) {
            return end;
        }
        let end = b[from..].iter().position(|c| *c == b'\n').map_or(b.len(), |n| from + n);
        known.set((from, end));
        end
    };
    // The place of the quote that closes a string, or None when there is none before `to`.
    let closes = |from: usize, q: u8, to: usize| {
        let mut i = from;
        while i < to {
            match b[i] {
                b'\\' => i += 2,
                c if c == q => return Some(i),
                _ => i += 1,
            }
        }
        None
    };
    while out.len() < b.len() {
        let i = out.len();
        let (c, next) = (b[i], b.get(i + 1).copied().unwrap_or(0));
        match c {
            b'/' if next == b'/' && code != Code::Css => wipe(&mut out, line_end(i)),
            b'/' if next == b'*' => {
                let (mut at, mut deep) = (i + 2, 1);
                while at < b.len() && deep > 0 {
                    if b[at..].starts_with(b"*/") {
                        deep -= 1;
                        at += 2;
                    } else if code == Code::Rust && b[at..].starts_with(b"/*") {
                        deep += 1;
                        at += 2;
                    } else {
                        at += 1;
                    }
                }
                wipe(&mut out, at);
            }
            b'/' if code == Code::Js && regex_follows(&out) => {
                let (mut at, mut set, to) = (i + 1, false, line_end(i));
                while at < to && (set || b[at] != b'/') {
                    match b[at] {
                        b'\\' => at += 1,
                        b'[' => set = true,
                        b']' => set = false,
                        _ => {}
                    }
                    at += 1;
                }
                // No closing slash on the line (the `/` of a JSX tag): it is no expression.
                if at < to {
                    out.push(b'"');
                    wipe(&mut out, at);
                    out.push(b'"');
                } else {
                    out.push(c);
                }
            }
            b'"' | b'\'' if code != Code::Rust => match closes(i + 1, c, line_end(i)) {
                Some(at) => {
                    out.push(c);
                    wipe(&mut out, at);
                    out.push(c);
                }
                // An apostrophe in the text of a page.
                None => out.push(c),
            },
            b'`' if code == Code::Js => {
                out.push(c);
                template(b, &mut out, &mut holes);
            }
            b'{' if !holes.is_empty() => {
                *holes.last_mut().unwrap_or(&mut 0) += 1;
                out.push(c);
            }
            b'}' if holes.last() == Some(&0) => {
                holes.pop();
                out.push(c);
                template(b, &mut out, &mut holes);
            }
            b'}' if !holes.is_empty() => {
                *holes.last_mut().unwrap_or(&mut 1) -= 1;
                out.push(c);
            }
            b'"' => {
                let at = closes(i + 1, b'"', b.len()).unwrap_or(b.len());
                out.push(c);
                wipe(&mut out, at);
                if at < b.len() {
                    out.push(c);
                }
            }
            // A character. A lifetime such as `'a` has no closing quote right after it.
            b'\'' => {
                let long = text[i + 1..].chars().next().map_or(1, char::len_utf8);
                let at = if next == b'\\' { closes(i + 1, b'\'', line_end(i)) } else { Some(i + 1 + long).filter(|a| b.get(*a) == Some(&b'\'')) };
                out.push(c);
                if let Some(at) = at {
                    wipe(&mut out, at);
                    out.push(c);
                }
            }
            b'r' if code == Code::Rust && matches!(next, b'"' | b'#') && !out.last().is_some_and(|p| is_word(*p) && *p != b'b') => {
                let signs = b[i + 1..].iter().take_while(|c| **c == b'#').count();
                if b.get(i + 1 + signs) == Some(&b'"') {
                    let close = [&b"\""[..], &b[i + 1..i + 1 + signs]].concat();
                    let from = i + 2 + signs;
                    let at = b[from..].windows(close.len()).position(|w| w == close).map_or(b.len(), |n| from + n + close.len());
                    wipe(&mut out, at);
                } else {
                    out.push(c);
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// Goes on in a template up to its closing quote, or up to `${`, which holds code again.
fn template(b: &[u8], out: &mut Vec<u8>, holes: &mut Vec<usize>) {
    while out.len() < b.len() {
        let i = out.len();
        match b[i] {
            b'`' => return out.push(b'`'),
            b'$' if b.get(i + 1) == Some(&b'{') => {
                out.extend(b"${");
                return holes.push(0);
            }
            b'\\' => {
                out.push(b' ');
                if let Some(c) = b.get(i + 1) {
                    out.push(if *c == b'\n' { b'\n' } else { b' ' });
                }
            }
            b'\n' => out.push(b'\n'),
            _ => out.push(b' '),
        }
    }
}

/// Does the statement go on after a line end that stands between these two?
fn goes_on(before: Option<u8>, after: &[u8]) -> bool {
    let ends_open = before.is_some_and(|c| matches!(c, b'=' | b'>' | b',' | b'?' | b':' | b'|' | b'&' | b'+' | b'-' | b'*' | b'/' | b'.' | b'<' | b'!' | b'%' | b'^' | b'~'));
    let starts_open = after.first().is_some_and(|c| matches!(c, b'.' | b'?' | b':' | b'|' | b'&' | b'+' | b'-' | b'*' | b'/' | b',' | b'=' | b'<' | b'>' | b'%' | b'^' | b'(' | b'[' | b'`'));
    let word = [&b"in "[..], b"instanceof ", b"extends ", b"as ", b"satisfies "].iter().any(|w| after.starts_with(w));
    ends_open || starts_open || word
}

/// The place after the piece that starts at `start`, in the text that `blank` made.
pub(super) fn piece_end(code: &[u8], start: usize, shape: Shape) -> usize {
    let mut open: Vec<u8> = Vec::new();
    let mut before = None;
    let mut i = start;
    while i < code.len() {
        let c = code[i];
        match c {
            b'(' | b'[' | b'{' => open.push(c),
            b')' | b']' | b'}' => {
                // The bracket of what the piece stands in: the piece ended before it.
                let Some(was) = open.pop() else { return i.max(start + 1) };
                if shape == Shape::Block && open.is_empty() && was == b'{' {
                    // `(): { a: string } {`: the first block was a type, the body comes after it.
                    let rest = &code[i + 1..];
                    let next = rest.iter().find(|c| !matches!(c, b' ' | b'\t' | b'\r')).copied();
                    if !next.is_some_and(|c| matches!(c, b'{' | b'>' | b'|' | b'&' | b'[' | b',')) {
                        return i + 1;
                    }
                }
            }
            b';' if open.is_empty() => return i + 1,
            b'\n' if open.is_empty() && shape == Shape::Statement => {
                let from = code[i..].iter().position(|c| !c.is_ascii_whitespace()).map_or(code.len(), |n| i + n);
                if !goes_on(before, &code[from..]) {
                    return i;
                }
            }
            _ => {}
        }
        if !c.is_ascii_whitespace() {
            before = Some(c);
        }
        i += 1;
    }
    code.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn end(text: &str, code: Code, shape: Shape) -> &str {
        let from = text.find('@').map_or(0, |i| i + 1);
        &text[from..piece_end(&blank(text, code), from, shape)]
    }

    #[test]
    fn a_block_ends_with_its_body_and_not_with_a_bracket_in_the_parameters_or_in_a_text() {
        for body in [
            "function a(s, o = {}) {\n  return 1;\n}",
            "function a({ x, y }) {\n  return `${x ? `}` : '{'} } ${{ y }}`;\n}",
            "function a(): { b: string } {\n  return /[/}{]+'/.test(s) ? 4 / 2 : 1; // }\n}",
            "function a() {\n  return <p>Don't stop</p>;\n}",
            "function a() {\n  return <p><b>x</b> {s.map((i) => <i>{i}</i>)}</p>;\n}",
            "class A extends B<{ c: 1 }> {\n  /* } */\n  d() {}\n}",
        ] {
            assert_eq!(end(&format!("{body}\nfunction next() {{}}\n"), Code::Js, Shape::Block), body);
        }
        for body in [
            "fn a<'x>(s: &'x str) -> &'x str {\n    s.trim_matches('{')\n}",
            "fn a() {\n    let t = r#\"} \"{ \"#; /* } /* } */ */ let q = '\\'';\n}",
            "enum E<'a> {\n    A(&'a str),\n}",
            "struct P(u8);",
        ] {
            assert_eq!(end(&format!("{body}\nfn next() {{}}\n"), Code::Rust, Shape::Block), body);
        }
    }

    #[test]
    fn a_statement_ends_where_it_ends_also_over_many_lines_and_without_a_semicolon() {
        for body in [
            "const A = Object.freeze({\n  b: 1,\n});",
            "const f = (x) =>\n  x\n    .map((y) => y)\n    .length;",
            "const f = ({ a }, b = {}) => {\n  return a;\n};",
            "type T =\n  | 'a;'\n  | { b: 1 };",
            "const n = 60 * 60 // the hour\n  + 1;",
        ] {
            assert_eq!(end(&format!("{body}\nconst next = 1;\n"), Code::Js, Shape::Statement), body);
            let bare = body.trim_end_matches(';');
            assert_eq!(end(&format!("{bare}\nconst next = 1\n"), Code::Js, Shape::Statement), bare);
        }
    }

    /// A packed file is one line. The time must grow with the length, not with its square.
    #[test]
    fn one_very_long_line_is_read_at_once() {
        let line = "a('b',\"c\",`d${e}`,f/2);if(g){h='i'}".repeat(60_000);
        let from = std::time::Instant::now();
        assert_eq!(blank(&line, Code::Js).len(), line.len());
        assert!(from.elapsed().as_secs() < 10, "{:?}", from.elapsed());
    }
}
