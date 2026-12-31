//! Secrets in what is being stored: finding them, and masking only their value.
//!
//! The scanner judges the VALUE, never the line: a placeholder word elsewhere on a line hides
//! nothing, and a look-alike (a variable name, "changeme", an environment reference) is not a
//! secret. A finding says which rule, which line and which bytes, and never holds the value.
//!
//! The rules are those of the JavaScript edition (`src/truth/secrets.mjs`), one for one, so
//! that both editions store the same bytes for the same file. Change them in both or in none.
//!
//! What the scanner cannot know: a password made of letters only, or a pass phrase with
//! spaces, looks like a name or a sentence and is not found.

use crate::enc::Value;
use crate::errors::Result;
use crate::hash::keyed_mark;
use crate::rulebook::rule_words;
use regex::bytes::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

pub const SCANNER_FORMAT: u64 = 3;
pub const MASK: &str = "**MASKED**";
const TEXT_PROBE: usize = 8192;
const MAX_VALUE: usize = 4096;
/// How far a line is looked at around a value.
const LINE_LOOK: usize = 2000;

/// `start` and `end` are places in the text that was read. For a text in UTF-16 that is its
/// form in UTF-8.
#[derive(Debug, Clone)]
pub struct SecretFinding {
    pub rule: &'static str,
    pub line: usize,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub masked: Vec<u8>,
    pub findings: Vec<SecretFinding>,
}

/// A rule that is one pattern. Group 1 holds the value.
struct PatternRule {
    name: &'static str,
    re: Regex,
    /// What may not stand right behind the match.
    not_before: fn(u8) -> bool,
    test: fn(&[u8]) -> bool,
}

struct Patterns {
    rules: Vec<PatternRule>,
    key_begin: Regex,
    placeholder: Regex,
    reference: Regex,
    word: Regex,
    secret_signs: Regex,
    digits_then_colon: Regex,
    coded_or_compared: Regex,
    template: Regex,
    date_time: Regex,
    host_port: Regex,
    sized_type: Regex,
    address_with_user: Regex,
    port_at_end: Regex,
    port: Regex,
    address: Regex,
    package_word: Regex,
    version: Regex,
    path: Regex,
    file_name: Regex,
    mail: Regex,
    name_part: Regex,
    regex_literal: Regex,
    call: Regex,
    dotted_name: Regex,
    field_part: Regex,
    name_alone: Regex,
    program_line: Regex,
    not_the_secret: Regex,
}

// Endings that files really have. (An ending is checked against a list, because a key with a
// dot in it, such as "Kx8+Qz/Yw3.Vb9", also "ends in a dot and letters".)
const FILE_ENDINGS: &str = "pem key pub p8 p12 pfx crt cer der jks json jsonc yaml yml toml ini env txt md js mjs cjs ts mts tsx jsx py rb go rs java kt cs c h cpp sh ps1 bat cmd xml html htm css scss sql db sqlite log cfg conf properties lock zip gz tar tgz png jpg jpeg gif svg ico pdf csv tsv";

// Every pattern works on bytes: one byte is one character, as in the JavaScript edition.
// There `\s` also takes the byte 0xA0, so it is named where that counts.
fn patterns() -> &'static Patterns {
    static PATS: OnceLock<Patterns> = OnceLock::new();
    PATS.get_or_init(|| {
        let re = |p: &str| Regex::new(&format!("(?-u){p}")).expect("valid regex");
        let any = |_: u8| false;
        let yes = |_: &[u8]| true;
        let rule = |name, p: &str, not_before: fn(u8) -> bool, test: fn(&[u8]) -> bool| PatternRule { name, re: re(p), not_before, test };
        Patterns {
            rules: vec![
                rule("aws-access-key", r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16})\b", any, yes),
                rule(
                    "aws-secret-key",
                    r#"(?i)aws_?secret_?(?:access_?)?key["']?[\s\xA0]*[:=][\s\xA0]*["']?([A-Za-z0-9/+=]{40})"#,
                    |b| b.is_ascii_alphanumeric() || b"/+=".contains(&b),
                    yes,
                ),
                rule("github-token", r"\b((?:gh[pousr]_[A-Za-z0-9]{36,255})|(?:github_pat_[A-Za-z0-9_]{60,255}))\b", any, yes),
                rule("slack-token", r"\b(xox[abprs]-[A-Za-z0-9-]{10,250})\b", any, yes),
                rule("stripe-key", r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,250})\b", any, yes),
                rule("google-api-key", r"\b(AIza[0-9A-Za-z_-]{35})", is_token_sign, yes),
                rule("jwt", r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})", any, yes),
                rule("ai-api-key", r"\b(sk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{32,255})", is_token_sign, yes),
                rule("azure-key", r"\b(?:AccountKey|SharedAccessKey|SharedSecretValue)[\s\xA0]*=[\s\xA0]*([A-Za-z0-9+/]{40,200}={0,2})", any, yes),
                rule("putty-private-key", r"Private-Lines: [0-9]+\r?\n((?:[A-Za-z0-9+/=]{1,80}\r?\n){1,200})", any, yes),
                rule(
                    "url-password",
                    r#"(?i)\b[a-z][a-z0-9+.-]{1,20}://[^\s\xA0:/@'"]{1,200}:([^\s\xA0@/'"]{3,200})@[^\s\xA0/'"]"#,
                    any,
                    |v| {
                        let p = patterns();
                        !p.placeholder.is_match(v) && !p.reference.is_match(v) && !p.port.is_match(v)
                    },
                ),
            ],
            key_begin: re(r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----"),
            // Words that are plainly not a secret when they are the whole value. A word that
            // only STARTS like a placeholder is not one.
            placeholder: re(
                r"(?i)^(?:x+|\*+|\.+|-+|_+|0+|1234\w*|abc(?:def\w*|\d*)|changeme|change[-_]?it|example\w*|sample\w*|dummy\w*|test\w*|fake\w*|placeholder|your(?:[-_][A-Za-z]+)*|(?:replace|insert|change|put|enter|add)[-_](?:me|it|key|here|this|your)[\w-]*|my[-_]?(?:password|secret|token|key)|password|passwd|secret|token|none|null|nil|undefined|true|false|todo|tbd|redacted|masked|hidden|\*\*masked\*\*)$",
            ),
            // A value that only points at where the secret really is.
            reference: re(r"^(?:\$[A-Za-z_{(]|\{\{|<|%[A-Za-z_])|^(?:process\.env\.\w+|os\.environ\b[^\r\n]*|[A-Za-z_][\w.]*\([^\r\n]*)$"),
            word: re(r"^[A-Za-z_./-]+$"),
            secret_signs: re(r"^[A-Za-z0-9_+/=.~!@#^*$%-]+$"),
            digits_then_colon: re(r"^([A-Za-z0-9_-]*\d[A-Za-z0-9_-]*):([^:]+)$"),
            coded_or_compared: re(r"%[0-9A-Fa-f]{2}|&&|^[=!]="),
            template: re(r"\$\{|\{\{|\}\}|\{[a-z_]+\}"),
            date_time: re(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$"),
            host_port: re(r"^[A-Za-z][\w.-]*:\d{1,5}$"),
            sized_type: re(r"^[A-Za-z_]\w*(?:\[\d*\])+$"),
            address_with_user: re(r"(?i)^[a-z][a-z0-9+.-]{1,20}://[^\s\xA0:/@]{1,200}:"),
            port_at_end: re(r"^\d{1,5}(?:[/?#]|$)"),
            port: re(r"^\d{1,5}[/?#]"),
            address: re(r"(?i)^[a-z][a-z0-9+.-]{1,20}://"),
            package_word: re(r"(?i)^(?:workspace|npm|file|link|catalog|portal|patch|git|github|gitlab|bitbucket|jsr|node|data|mailto|tel|urn):"),
            version: re(r"(?i)^[\^~<>=v]{0,2}\d+\.\d+(?:\.\d+)?(?:[-+](?:rc|alpha|beta|dev|pre|next|canary|nightly|snapshot|build|\d)[\w.]{0,12})?$"),
            path: re(r"^(?:~?/|\.{1,2}[\\/]|[A-Za-z]:[\\/])[\w.@~\\/-]*(?:#[\w-]*)?$"),
            file_name: re(r"^(?:[\w.@~+-]+/)*[\w@~+-][\w.@~+-]*\.([a-z][a-z0-9]{0,6})(?:#[\w-]*)?$"),
            mail: re(r"^([\w.+-]+)@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}$"),
            name_part: re(r"^(?:[A-Za-z]{1,20}\d{0,4}[A-Za-z]{0,3}|\d{1,4}[A-Za-z]{0,6})$"),
            regex_literal: re(r"^/(?:[^/\\\n\[]|\\[^\r\n]|\[(?:[^\]\\\n]|\\[^\r\n])*\])+/[dgimsuvy]{0,8}(?:$|[\s\xA0;,.)])"),
            call: re(r"^[A-Za-z_$][\w$.]*\("),
            dotted_name: re(r"^!?[A-Za-z_$][\w$]*(?:!?\.[A-Za-z_$][\w$]*)+!?$"),
            field_part: re(r"^!?(?:[A-Za-z_$]{1,24}\d{0,3}[A-Za-z_$]{0,24})!?$"),
            name_alone: re(r"^[A-Za-z_$][\w$]*$"),
            program_line: re(
                r"^(?:(?:export[\s\xA0]+)?(?:const|let|var|function|class|default)\b|return\b|if\b|else\b|for\b|while\b|def\b|public\b|private\b|protected\b|static\b|final\b|this\.|self\.)",
            ),
            // A name that goes on with one of these words names a PLACE or a KIND, not the
            // secret itself: tokenUrl, secret_file, passwordHint, apiKeyEnv.
            not_the_secret: re(
                r"(?i)(?:ur[il]|path|file|filename|dir|folder|name|type|kind|mode|header|prefix|suffix|field|env|label|class|hint|length|size|count|expir(?:y|es|ed|ation)(?:at|in)?|ttl|timeout|algorithm|strategy|provider|endpoint|scope|storage[-_]?key|regex|pattern|format|version|commit|checksum|digest|enabled|required|date|time|timestamp|(?:ed|es)[-_]?(?:at|on|in))(?:[-_]?v?\d{0,3})$",
            ),
        }
    })
}

fn is_token_sign(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_word_sign(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_space(b: u8) -> bool {
    matches!(b, b'\t'..=b'\r' | b' ' | 0xA0)
}

fn holds(text: &[u8], part: &[u8]) -> bool {
    text.windows(part.len()).any(|w| w == part)
}

// In bits for one sign, added up in the order in which the signs first appear.
fn entropy(value: &[u8]) -> f64 {
    let mut seen: Vec<(u8, usize)> = Vec::new();
    for b in value {
        match seen.iter_mut().find(|(s, _)| s == b) {
            Some((_, n)) => *n += 1,
            None => seen.push((*b, 1)),
        }
    }
    let all = value.len() as f64;
    seen.iter().fold(0.0, |h, (_, n)| {
        let share = *n as f64 / all;
        h - share * share.log2()
    })
}

// Text in another language is stored as bytes above 127. A value that is mostly such bytes, or
// that holds them and no digit, is a word or a sentence of that language, not a secret.
fn is_foreign_text(value: &[u8]) -> bool {
    let high = value.iter().filter(|b| **b > 127).count();
    high > 0 && (high * 2 > value.len() || !value.iter().any(u8::is_ascii_digit))
}

fn mixes(value: &[u8]) -> (bool, bool, bool) {
    (value.iter().any(u8::is_ascii_lowercase), value.iter().any(u8::is_ascii_uppercase), value.iter().any(u8::is_ascii_digit))
}

// An address that carries a user name and a password. What follows the second colon is not
// the port of a host.
fn is_address_with_password(value: &[u8]) -> bool {
    let p = patterns();
    let Some(front) = p.address_with_user.find(value) else { return false };
    let rest = &value[front.end()..];
    rest.first().is_some_and(|b| !is_space(*b) && *b != b'/') && !p.port_at_end.is_match(rest)
}

fn is_file_name(value: &[u8]) -> bool {
    let ending = patterns().file_name.captures(value).and_then(|c| c.get(1));
    ending.is_some_and(|m| FILE_ENDINGS.split(' ').any(|e| e.as_bytes() == m.as_bytes()))
}

// The part before the "@" is not a mix of capitals, small letters and digits: such a mix is a
// key with an "@" in it.
fn is_mail(value: &[u8]) -> bool {
    let front = patterns().mail.captures(value).and_then(|c| c.get(1));
    front.is_some_and(|m| mixes(m.as_bytes()) != (true, true, true))
}

// At least two words joined by "-", "_" or ".", such as "X-Auth-Token-V2".
fn is_name(value: &[u8]) -> bool {
    let parts: Vec<&[u8]> = value.split(|b| matches!(b, b'-' | b'_' | b'.')).collect();
    parts.len() >= 2 && parts[0].first().is_some_and(u8::is_ascii_alphabetic) && parts.iter().all(|w| patterns().name_part.is_match(w))
}

// Whether a value assigned to a secret-sounding name really looks like a secret.
// `quoted`: it stood in quotes, so somebody typed it, and any sign may stand in it.
// `password`: the name in front is a word for a password; behind it, words joined by signs
// WITH a digit are a password a person made up ("Winter_2025"), not the name of a thing.
fn looks_secret(value: &[u8], quoted: bool, password: bool) -> bool {
    let p = patterns();
    if value.len() < 8 || value.len() > MAX_VALUE || holds(value, MASK.as_bytes()) {
        return false;
    }
    if p.placeholder.is_match(value) || p.reference.is_match(value) || p.word.is_match(value) {
        return false;
    }
    if value.iter().all(|b| *b == value[0]) || value.iter().any(|b| matches!(b, b'\t'..=b'\r' | b' ')) {
        return false;
    }
    let (small, capital, digit) = mixes(value);
    if !is_address_with_password(value) {
        if !quoted {
            let signs = match p.digits_then_colon.captures(value) {
                Some(c) => [&c[1], &c[2]].concat(),
                None => value.to_vec(),
            };
            if !p.secret_signs.is_match(&signs) || p.coded_or_compared.is_match(value) {
                return false;
            }
        }
        let plain = [&p.template, &p.address, &p.package_word, &p.version, &p.path, &p.date_time, &p.host_port, &p.sized_type];
        if plain.iter().any(|re| re.is_match(value)) || is_file_name(value) || is_mail(value) || is_foreign_text(value) {
            return false;
        }
        if is_name(value) && !(password && digit) {
            return false;
        }
    }
    let sign = value.iter().any(|b| !b.is_ascii_alphanumeric());
    // Without a digit it is words joined by signs, unless small letters, capital letters and a
    // sign all stand in it.
    if !digit && !(small && capital && sign) {
        return false;
    }
    let classes = [small, capital, digit, sign].iter().filter(|c| **c).count();
    let h = entropy(value);
    (h >= 3.0 && (classes >= 2 || value.len() >= 20)) || (h >= 2.5 && classes >= 3)
}

// What stands behind "Bearer" or "Basic" in a header.
fn bearer_looks_secret(value: &[u8]) -> bool {
    let (small, capital, digit) = mixes(value);
    digit && (small || capital) && !holds(value, MASK.as_bytes()) && !patterns().placeholder.is_match(value) && !is_name(value) && !is_file_name(value)
}

// A value WITHOUT quotes that is plainly code is not a secret: an index or an array, an
// object, a regular expression, a path to a field, a variable on a line of a program, a call.
fn plainly_code(value: &[u8], text: &[u8], start: usize) -> bool {
    let p = patterns();
    if text.get(start + value.len()) == Some(&b']') && value.contains(&b'[') {
        return true;
    }
    let look = &text[start..text.len().min(start + LINE_LOOK)];
    let tail = look.split(|b| *b == b'\n').next().unwrap_or(look);
    let tail = tail.strip_suffix(b"\r").unwrap_or(tail);
    let closed = match value[0] {
        b'[' => tail.contains(&b']'),
        b'{' => value.get(1) != Some(&b'{') && tail.contains(&b'}'),
        b'/' => tail.len() < LINE_LOOK && tail.iter().any(|b| b"[\\^$*?|(".contains(b)) && p.regex_literal.is_match(tail),
        _ => false,
    };
    if closed || (p.dotted_name.is_match(value) && value.split(|b| *b == b'.').all(|w| w.len() <= 40 && p.field_part.is_match(w))) {
        return true;
    }
    if p.name_alone.is_match(value) {
        let before = &text[start.saturating_sub(LINE_LOOK)..start];
        let before = before.rsplit(|b| *b == b'\n').next().unwrap_or(before);
        let line = [before, tail].concat();
        let from = line.iter().position(|b| !is_space(*b)).unwrap_or(line.len());
        let to = line.iter().rposition(|b| !is_space(*b)).map_or(from, |k| k + 1);
        if line[from..to].ends_with(b";") || p.program_line.is_match(&line[from..to]) {
            return true;
        }
    }
    p.call.is_match(tail)
}

// A private key block, found by walking the text: what stands between its BEGIN line and its
// END line. A kind whose END is missing is looked for once only.
fn find_private_keys(text: &[u8], out: &mut Vec<SecretFinding>) {
    let mut no_end: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut at = 0;
    while let Some(c) = patterns().key_begin.captures_at(text, at) {
        let from = c.get(0).map_or(text.len(), |m| m.end());
        at = from;
        let kind = &c[1];
        if no_end.contains(kind) {
            continue;
        }
        let end_line = [b"-----END ", kind, b"-----"].concat();
        let Some(end) = find_from(text, &end_line, from) else {
            no_end.insert(kind.to_vec());
            continue;
        };
        if end - from >= 20 {
            out.push(SecretFinding { rule: "private-key", line: 0, start: from, end });
            at = end;
        }
    }
}

fn find_from(text: &[u8], part: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    while let Some(k) = text[at..].iter().position(|b| *b == part[0]) {
        at += k;
        if text[at..].starts_with(part) {
            return Some(at);
        }
        at += 1;
    }
    None
}

// How many bytes from `at` on fit, at most `max + 1` (one more than allowed says "too long").
fn run_of(text: &[u8], at: usize, max: usize, fits: fn(u8) -> bool) -> usize {
    text[at..].iter().take(max + 1).take_while(|b| fits(**b)).count()
}

fn starts_with(text: &[u8], at: usize, word: &[u8]) -> bool {
    text.get(at..at + word.len()).is_some_and(|t| t.eq_ignore_ascii_case(word))
}

/// A secret-sounding name, a sign, and a value behind it.
struct Assigned {
    /// What the name goes on with ("Url" of tokenUrl).
    more: (usize, usize),
    value: (usize, usize),
    quoted: bool,
    /// The end of the whole match.
    end: usize,
}

// The ends of a secret-sounding name that starts at `s`, the longest first.
fn name_ends(text: &[u8], s: usize) -> Vec<usize> {
    let is = |word: &str| starts_with(text, s, word.as_bytes());
    let two = |a: &str, b: &str| {
        if !is(a) {
            return None;
        }
        let at = s + a.len();
        let at = if matches!(text.get(at), Some(b'-' | b'_')) { at + 1 } else { at };
        starts_with(text, at, b.as_bytes()).then_some(at + b.len())
    };
    match text[s].to_ascii_lowercase() {
        b'p' if is("pass") => ["password", "passwd", "pass"].iter().filter(|w| is(w)).map(|w| s + w.len()).collect(),
        b'p' if is("pwd") => vec![s + 3],
        b'p' => two("private", "key").into_iter().collect(),
        b's' if is("secret") => vec![s + 6],
        b't' if is("token") && !is("tokeniz") => vec![s + 5],
        b'c' => two("client", "secret").into_iter().collect(),
        // A name with AUTHOR or AUTHORS in it names a person.
        b'a' if is("auth") => {
            let letter = |k: usize| text.get(s + k).is_some_and(u8::is_ascii_alphabetic);
            let author = (is("author") && !letter(6)) || (is("authors") && !letter(7));
            if author { Vec::new() } else { vec![s + 4] }
        }
        b'a' => two("api", "key").or_else(|| two("access", "key")).into_iter().collect(),
        _ => Vec::new(),
    }
}

// A value without quotes ends at a space, a quote, a comma, a bracket, an "&" (the next part
// of an address) or a letter of another language.
fn in_bare_value(b: u8) -> bool {
    b < 0x80 && !is_space(b) && !b"\"',;()]&".contains(&b)
}

// `bare` is the last run of signs without quotes that was measured (from, to), so that a long
// run with many names in it is walked once.
fn assigned_at(text: &[u8], s: usize, bare: &mut (usize, usize)) -> Option<Assigned> {
    let blanks = |mut at: usize| {
        while matches!(text.get(at), Some(b' ' | b'\t')) {
            at += 1;
        }
        at
    };
    for name_end in name_ends(text, s) {
        let more = run_of(text, name_end, 40, is_token_sign);
        if more > 40 {
            continue;
        }
        let mut at = name_end + more;
        if matches!(text.get(at), Some(b'"' | b'\'')) {
            at += 1;
        }
        if text.get(at) == Some(&b']') {
            at += 1;
        }
        at = blanks(at);
        // Name and value stand on one line, so the end of a line is never stepped over.
        let signs: &[usize] = match (text.get(at), text.get(at + 1)) {
            (Some(b':'), Some(b'=')) | (Some(b'='), Some(b'>')) => &[2, 1],
            (Some(b':' | b'='), _) => &[1],
            _ => &[],
        };
        for sign in signs {
            let v = blanks(at + sign);
            let more = (name_end, name_end + more);
            match text.get(v) {
                Some(&q @ (b'"' | b'\'')) => {
                    let not_end: fn(u8) -> bool = if q == b'"' { |b| b != b'"' && b != b'\n' } else { |b| b != b'\'' && b != b'\n' };
                    let n = run_of(text, v + 1, MAX_VALUE, not_end);
                    if (8..=MAX_VALUE).contains(&n) && text.get(v + 1 + n) == Some(&q) {
                        return Some(Assigned { more, value: (v + 1, v + 1 + n), quoted: true, end: v + n + 2 });
                    }
                }
                Some(_) => {
                    if !(bare.0..bare.1).contains(&v) {
                        *bare = (v, v + run_of(text, v, text.len(), in_bare_value));
                    }
                    let n = bare.1 - v;
                    if (8..=MAX_VALUE).contains(&n) && text.get(v + n) != Some(&b'(') {
                        return Some(Assigned { more, value: (v, v + n), quoted: false, end: v + n });
                    }
                }
                None => {}
            }
        }
    }
    None
}

fn find_assigned(text: &[u8], out: &mut Vec<SecretFinding>) {
    let (mut s, mut bare) = (0, (0, 0));
    while s < text.len() {
        let Some(a) = assigned_at(text, s, &mut bare) else {
            s += 1;
            continue;
        };
        let value = &text[a.value.0..a.value.1];
        let password = starts_with(text, s, b"pass") || starts_with(text, s, b"pwd");
        if !patterns().not_the_secret.is_match(&text[a.more.0..a.more.1])
            && looks_secret(value, a.quoted, password)
            && (a.quoted || !plainly_code(value, text, a.value.0))
        {
            out.push(SecretFinding { rule: "assigned-secret", line: 0, start: a.value.0, end: a.value.1 });
        }
        s = a.end;
    }
}

fn find_bearer(text: &[u8], out: &mut Vec<SecretFinding>) {
    let in_token: fn(u8) -> bool = |b| b.is_ascii_alphanumeric() || b"._~+/=-".contains(&b);
    let mut s = 0;
    while let Some(k) = text[s..].iter().position(|b| *b == b'B') {
        s += k;
        let word = [&b"Bearer"[..], b"Basic"].into_iter().find(|w| text[s..].starts_with(w));
        let fresh = s == 0 || !is_word_sign(text[s - 1]);
        if let (Some(word), true) = (word, fresh) {
            let from = s + word.len();
            let v = from + text[from..].iter().take_while(|b| matches!(b, b' ' | b'\t')).count();
            let n = run_of(text, v, MAX_VALUE, in_token);
            if v > from && (20..=MAX_VALUE).contains(&n) {
                if bearer_looks_secret(&text[v..v + n]) {
                    out.push(SecretFinding { rule: "bearer-token", line: 0, start: v, end: v + n });
                }
                s = v + n;
                continue;
            }
        }
        s += 1;
    }
}

fn find_pattern(rule: &PatternRule, text: &[u8], out: &mut Vec<SecretFinding>) {
    let mut at = 0;
    while let Some(whole) = rule.re.find_at(text, at) {
        if text.get(whole.end()).is_some_and(|b| (rule.not_before)(*b)) {
            at = whole.start() + 1; // it goes on, so it is no match: look on right behind its start
            continue;
        }
        let Some(value) = rule.re.captures_at(text, whole.start()).and_then(|c| c.get(1)) else { break };
        if (rule.test)(value.as_bytes()) {
            out.push(SecretFinding { rule: rule.name, line: 0, start: value.start(), end: value.end() });
        }
        at = whole.end();
    }
}

// Every secret in a text, sorted, never overlapping.
fn find_secrets(text: &[u8], accepted: &Accepted) -> Vec<SecretFinding> {
    let mut found = Vec::new();
    find_private_keys(text, &mut found);
    for rule in &patterns().rules {
        find_pattern(rule, text, &mut found);
    }
    find_assigned(text, &mut found);
    find_bearer(text, &mut found);
    found.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
    let mut out: Vec<SecretFinding> = Vec::new();
    for f in found {
        match out.last_mut() {
            // Two findings that overlap are one value to mask.
            Some(last) if f.start < last.end => last.end = last.end.max(f.end),
            _ => out.push(f),
        }
    }
    out.retain(|f| !accepted.has(&text[f.start..f.end]));
    let (mut line, mut at) = (1, 0);
    for f in &mut out {
        line += text[at..f.start].iter().filter(|b| **b == b'\n').count();
        at = f.start;
        f.line = line;
    }
    out
}

fn mask_all(text: &[u8], findings: &[SecretFinding]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut at = 0;
    for f in findings {
        out.extend_from_slice(&text[at..f.start]);
        out.extend_from_slice(MASK.as_bytes());
        at = f.end;
    }
    out.extend_from_slice(&text[at..]);
    out
}

/// How the letters of a text are written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// One byte per letter, or UTF-8.
    Plain,
    Utf16Le,
    Utf16Be,
}

// The form of a text, and how many bytes its mark takes. None: it is not text. UTF-16 is known
// by its two-byte mark, or, without one, by its look: every second byte is zero.
fn form_of(bytes: &[u8]) -> Option<(Form, usize)> {
    if bytes.starts_with(&[0xFF, 0xFE]) && !(bytes.len() >= 4 && bytes[2] == 0 && bytes[3] == 0) {
        return Some((Form::Utf16Le, 2));
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return Some((Form::Utf16Be, 2));
    }
    let probe = &bytes[..bytes.len().min(TEXT_PROBE)];
    if !probe.contains(&0) {
        return Some((Form::Plain, 0));
    }
    let pairs = probe.len() / 2;
    if pairs >= 8 {
        let zeros = |k: usize| probe.as_chunks::<2>().0.iter().filter(|c| c[k] == 0).count() as f64;
        let (even, odd, all) = (zeros(0), zeros(1), pairs as f64);
        if odd > all * 0.4 && even < all * 0.05 {
            return Some((Form::Utf16Le, 0));
        }
        if even > all * 0.4 && odd < all * 0.05 {
            return Some((Form::Utf16Be, 0));
        }
    }
    None
}

fn utf16_to_utf8(body: &[u8], form: Form) -> Vec<u8> {
    let units = body.as_chunks::<2>().0.iter().map(|c| if form == Form::Utf16Be { u16::from_be_bytes(*c) } else { u16::from_le_bytes(*c) });
    char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER)).collect::<String>().into_bytes()
}

fn utf8_to_utf16(view: &[u8], form: Form) -> Vec<u8> {
    let text = String::from_utf8_lossy(view);
    text.encode_utf16().flat_map(|u| if form == Form::Utf16Be { u.to_be_bytes() } else { u.to_le_bytes() }).collect()
}

/// The look-alikes the owner accepted as not secret (the setting `secrets.accepted`), each by
/// its fingerprint: a keyed mark of the value, so that the value is written nowhere.
#[derive(Debug, Clone, Default)]
pub struct Accepted {
    store_id: String,
    marks: BTreeSet<String>,
}

impl Accepted {
    pub fn of(store_id: &str, rules: &BTreeMap<String, Value>) -> Self {
        let marks = rule_words(rules, "secrets.accepted").into_iter().map(ToString::to_string).collect();
        Self { store_id: store_id.to_string(), marks }
    }

    fn has(&self, value: &[u8]) -> bool {
        !self.marks.is_empty() && secret_fingerprint(&self.store_id, value).is_ok_and(|m| self.marks.contains(&m))
    }
}

pub fn secret_fingerprint(store_id: &str, value: &[u8]) -> Result<String> {
    Ok(hex::encode(keyed_mark(format!("secret-ok:{store_id}").as_bytes(), value)?))
}

pub fn scan_and_mask(bytes: &[u8]) -> ScanResult {
    scan_and_mask_for(bytes, &Accepted::default())
}

/// `scan_and_mask`, and the look-alikes that the owner accepted are left as they are.
/// The masked bytes have the form in which the text came.
pub fn scan_and_mask_for(bytes: &[u8], accepted: &Accepted) -> ScanResult {
    let Some((form, skip)) = form_of(bytes) else {
        return ScanResult { masked: bytes.to_vec(), findings: Vec::new() };
    };
    if form != Form::Plain {
        let view = utf16_to_utf8(&bytes[skip..], form);
        let findings = find_secrets(&view, accepted);
        if !findings.is_empty() {
            let mut masked = bytes[..skip].to_vec();
            masked.extend(utf8_to_utf16(&mask_all(&view, &findings), form));
            if (bytes.len() - skip) % 2 == 1 {
                masked.extend(bytes.last()); // a stray last byte is kept
            }
            return ScanResult { masked, findings };
        }
        // A text that only wears the mark of UTF-16 is read as the plain text it is.
    }
    let findings = find_secrets(bytes, accepted);
    ScanResult { masked: mask_all(bytes, &findings), findings }
}

#[cfg(test)]
mod tests;
