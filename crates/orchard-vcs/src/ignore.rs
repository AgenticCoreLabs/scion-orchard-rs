//! Ignore rules: what a read of a folder leaves out.
//!
//! The rules are those of Git's ignore files, so a read skips what Git skips:
//!   - one pattern per line; an empty line or a line that starts with `#` is no pattern;
//!   - `!` in front takes a path back in; a later pattern wins over an earlier one;
//!   - `/` in front, or anywhere inside, ties the pattern to the folder of its ignore file;
//!     without one it names a file or folder at any depth below;
//!   - `/` at the end matches folders only;
//!   - `*` is any run of characters but `/`; `?` is one; `[a-z]` is one of a set;
//!     `**/` in front is "in any folder"; `/**` at the end is "everything inside";
//!     `/**/` is "any folders, or none, in between";
//!   - what lies inside an ignored folder cannot be taken back in.
//!
//! Read in every folder: `.gitignore`, then `.orchardignore` (so it wins); and once, with the
//! lowest rank, `.git/info/exclude`. Git's own files for one machine are not read, and letter
//! case always counts: a read gives the same answer on every machine, and the same answer as
//! the JavaScript edition. One small difference to Git: `?` and `[…]` stand for one character,
//! where Git counts bytes (for Git, "é" is two).

use std::path::Path;
use std::rc::Rc;

/// The ignore files of a folder, the weaker first.
const GITIGNORE: &str = ".gitignore";
const ORCHARDIGNORE: &str = ".orchardignore";

/// Which ignore files a read follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Follow {
    /// `.gitignore`, `.orchardignore` and `.git/info/exclude`.
    #[default]
    All,
    /// `.orchardignore` only.
    OrchardOnly,
    /// None: every file is read.
    Nothing,
}

#[derive(Debug, Clone)]
enum Item {
    Range(char, char),
    Class(&'static str),
}

impl Item {
    fn holds(&self, c: char) -> bool {
        match self {
            Self::Range(a, b) => (*a..=*b).contains(&c),
            Self::Class(name) => match *name {
                "alnum" => c.is_ascii_alphanumeric(),
                "alpha" => c.is_ascii_alphabetic(),
                "blank" => matches!(c, ' ' | '\t'),
                "cntrl" => c.is_ascii_control(),
                "digit" => c.is_ascii_digit(),
                "graph" => c.is_ascii_graphic(),
                "lower" => c.is_ascii_lowercase(),
                "print" => c == ' ' || c.is_ascii_graphic(),
                "punct" => c.is_ascii_punctuation(),
                "space" => matches!(c, ' ' | '\t'..='\r'),
                "upper" => c.is_ascii_uppercase(),
                _ => c.is_ascii_hexdigit(),
            },
        }
    }
}

// The named sets Git knows inside square brackets, such as [[:digit:]].
const CLASSES: [&str; 12] = ["alnum", "alpha", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space", "upper", "xdigit"];

/// One step of a pattern.
#[derive(Debug, Clone)]
enum Step {
    /// Exactly this text.
    Text(Vec<char>),
    /// One character of a set, but never `/`.
    Set { negate: bool, items: Vec<Item> },
    /// One character but `/`.
    One,
    /// Any characters but `/`, or none.
    Run,
    /// Any folders, or none.
    Dirs,
    /// Everything.
    Rest,
}

#[derive(Debug)]
pub struct Rule {
    steps: Vec<Step>,
    anchored: bool,
    negate: bool,
    dir_only: bool,
    /// The folder of the ignore file, `""` for the root.
    dir: String,
}

// Reads the set that starts at `p[at] == '['`: the step, and the place after the closing `]`.
// None when there is no closing bracket.
fn bracket(p: &[char], at: usize) -> Option<(Step, usize)> {
    // Characters as they are written; `true` marks a `-` that can make a range.
    enum Part {
        Char(char, bool),
        Class(&'static str),
    }
    let mut j = at + 1;
    let negate = matches!(p.get(j), Some('!' | '^'));
    if negate {
        j += 1;
    }
    let mut parts = Vec::new();
    let mut first = true;
    let end = loop {
        let ch = *p.get(j)?;
        if ch == ']' && !first {
            break j + 1;
        }
        first = false;
        if ch == '[' && p.get(j + 1) == Some(&':') {
            if let Some(close) = (j + 2..p.len().saturating_sub(1)).find(|&k| p[k] == ':' && p[k + 1] == ']') {
                let name: String = p[j + 2..close].iter().collect();
                if let Some(known) = CLASSES.iter().find(|c| **c == name) {
                    parts.push(Part::Class(known));
                    j = close + 2;
                    continue;
                }
            }
        }
        if ch == '\\' && j + 1 < p.len() {
            parts.push(Part::Char(p[j + 1], false)); // an escaped character stands for itself
            j += 2;
            continue;
        }
        parts.push(Part::Char(ch, ch == '-'));
        j += 1;
    };
    let mut items = Vec::new();
    let mut k = 0;
    while k < parts.len() {
        match (&parts[k], parts.get(k + 1), parts.get(k + 2)) {
            (Part::Char(a, _), Some(Part::Char(_, true)), Some(Part::Char(b, _))) => {
                items.push(Item::Range(*a, *a)); // "z-a" holds "z" alone, as in Git
                items.push(Item::Range(*a, *b));
                k += 3;
            }
            (Part::Char(a, _), _, _) => {
                items.push(Item::Range(*a, *a));
                k += 1;
            }
            (Part::Class(name), _, _) => {
                items.push(Item::Class(name));
                k += 1;
            }
        }
    }
    Some((Step::Set { negate, items }, end))
}

fn steps_of(p: &[char]) -> Vec<Step> {
    fn plain(steps: &mut Vec<Step>, c: char) {
        if let Some(Step::Text(t)) = steps.last_mut() {
            t.push(c);
        } else {
            steps.push(Step::Text(vec![c]));
        }
    }
    fn run(steps: &mut Vec<Step>) {
        if !matches!(steps.last(), Some(Step::Run)) {
            steps.push(Step::Run);
        }
    }
    let mut steps = Vec::new();
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            '*' if p.get(i + 1) == Some(&'*') => {
                let before = i == 0 || p[i - 1] == '/';
                match p.get(i + 2) {
                    Some('/') if before => {
                        steps.push(Step::Dirs); // "**/"
                        i += 3;
                    }
                    None if before => {
                        steps.push(Step::Rest); // "/**" at the end
                        i += 2;
                    }
                    _ => {
                        run(&mut steps); // "**" elsewhere is "*"
                        i += 2;
                    }
                }
            }
            '*' => {
                run(&mut steps);
                i += 1;
            }
            '?' => {
                steps.push(Step::One);
                i += 1;
            }
            '[' => {
                if let Some((set, end)) = bracket(p, i) {
                    steps.push(set);
                    i = end;
                } else {
                    plain(&mut steps, '['); // no closing bracket: a plain "["
                    i += 1;
                }
            }
            '\\' if i + 1 < p.len() => {
                plain(&mut steps, p[i + 1]);
                i += 2;
            }
            c => {
                plain(&mut steps, c);
                i += 1;
            }
        }
    }
    steps
}

// Whether a path fits. Each step moves on ALL the places of the path that can be reached so
// far, so a path is read at most once for each step: a crafted pattern cannot make it slow.
fn fits(steps: &[Step], rel: &[char], anchored: bool) -> bool {
    let n = rel.len();
    let mut at = vec![0usize]; // the places reached so far, in rising order, each once
    if !anchored {
        at.extend(rel.iter().enumerate().filter(|(_, c)| **c == '/').map(|(k, _)| k + 1));
    }
    for step in steps {
        let mut next: Vec<usize> = Vec::new();
        match step {
            Step::Run => {
                for &from in &at {
                    if next.last().is_some_and(|done| from <= *done) {
                        continue;
                    }
                    let end = rel[from..].iter().position(|c| *c == '/').map_or(n, |k| from + k);
                    next.extend(from..=end);
                }
            }
            Step::Dirs => {
                let mut k = 0;
                let mut open = false; // a folder name that began at a reached place is being read
                for place in 0..=n {
                    let ended = open && place >= 2 && rel[place - 1] == '/' && rel[place - 2] != '/';
                    let here = at.get(k) == Some(&place);
                    if here {
                        k += 1;
                    }
                    let reached = here || ended;
                    if reached {
                        next.push(place);
                    }
                    open = if place > 0 && rel[place - 1] == '/' { reached } else { open || reached };
                }
            }
            Step::Rest => next.extend(at[0]..=n),
            Step::One => next.extend(at.iter().filter(|&&p| p < n && rel[p] != '/').map(|p| p + 1)),
            Step::Set { negate, items } => {
                let one = |c: char| c != '/' && items.iter().any(|i| i.holds(c)) != *negate;
                next.extend(at.iter().filter(|&&p| p < n && one(rel[p])).map(|p| p + 1));
            }
            Step::Text(text) => next.extend(at.iter().filter(|&&p| rel[p..].starts_with(text)).map(|p| p + text.len())),
        }
        if next.is_empty() {
            return false;
        }
        at = next;
    }
    at.last() == Some(&n)
}

/// The patterns of one ignore file. `dir`: the folder it rules, relative to the root that is
/// read, `""` for the root itself.
pub fn parse(text: &str, dir: &str) -> Vec<Rc<Rule>> {
    let mut rules = Vec::new();
    for raw in text.strip_prefix('\u{feff}').unwrap_or(text).split('\n') {
        let mut line = raw.strip_suffix('\r').unwrap_or(raw).to_string();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Spaces at the end do not count, unless a backslash keeps them.
        // (Only spaces: Git keeps a tab at the end as part of the name.)
        let bare = line.trim_end_matches(' ').len();
        if bare < line.len() {
            if line[..bare].ends_with('\\') {
                line.truncate(bare - 1);
                line.push(' ');
            } else {
                line.truncate(bare);
            }
        }
        let mut rest = line.as_str();
        let negate = rest.starts_with('!');
        if negate || rest.starts_with("\\!") || rest.starts_with("\\#") {
            rest = &rest[1..];
        }
        let dir_only = rest.ends_with('/');
        rest = rest.trim_end_matches('/');
        let anchored = rest.contains('/');
        let body: Vec<char> = rest.strip_prefix('/').unwrap_or(rest).chars().collect();
        if body.is_empty() {
            continue;
        }
        rules.push(Rc::new(Rule { steps: steps_of(&body), anchored, negate, dir_only, dir: dir.to_string() }));
    }
    rules
}

/// Whether a path is left out. `rules`: every pattern that rules over it, the weakest first.
pub fn ignored(rules: &[Rc<Rule>], rel: &str, is_dir: bool) -> bool {
    for r in rules.iter().rev() {
        if r.dir_only && !is_dir {
            continue;
        }
        let local = if r.dir.is_empty() {
            Some(rel)
        } else {
            rel.strip_prefix(r.dir.as_str()).and_then(|s| s.strip_prefix('/'))
        };
        let Some(local) = local else { continue };
        if fits(&r.steps, &local.chars().collect::<Vec<_>>(), r.anchored) {
            return !r.negate;
        }
    }
    false
}

// An ignore file that is a link is never followed, and one that cannot be read does not count.
fn text_of(file: &Path) -> Option<String> {
    if !std::fs::symlink_metadata(file).ok()?.is_file() {
        return None;
    }
    Some(String::from_utf8_lossy(&std::fs::read(file).ok()?).into_owned())
}

/// The rules that hold for the whole folder, before any ignore file inside it.
pub fn of_root(root: &Path, follow: Follow) -> Rc<Vec<Rc<Rule>>> {
    let text = if follow == Follow::All { text_of(&root.join(".git").join("info").join("exclude")) } else { None };
    Rc::new(text.map_or_else(Vec::new, |t| parse(&t, "")))
}

/// The rules of one folder: those it inherits, and those of its own ignore files.
pub fn of_folder(full: &Path, rel: &str, inherited: &Rc<Vec<Rc<Rule>>>, follow: Follow) -> Rc<Vec<Rc<Rule>>> {
    let names: &[&str] = match follow {
        Follow::All => &[GITIGNORE, ORCHARDIGNORE],
        Follow::OrchardOnly => &[ORCHARDIGNORE],
        Follow::Nothing => &[],
    };
    let own: Vec<Rc<Rule>> = names.iter().filter_map(|n| text_of(&full.join(n))).flat_map(|t| parse(&t, rel)).collect();
    if own.is_empty() {
        return Rc::clone(inherited);
    }
    Rc::new(inherited.iter().cloned().chain(own).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out(patterns: &str, rel: &str) -> bool {
        // As a walk does it: a file inside an ignored folder is left out with the folder.
        let rules = parse(patterns, "");
        let ends: Vec<usize> = rel.match_indices('/').map(|(i, _)| i).collect();
        ends.iter().any(|&i| ignored(&rules, &rel[..i], true)) || ignored(&rules, rel, false)
    }

    #[test]
    fn patterns_mean_what_they_mean_in_git() {
        for (patterns, rel, want) in [
            ("node_modules/", "node_modules/x/a.js", true),
            ("node_modules/", "pkg/node_modules/a.js", true),
            ("node_modules/", "node_modules", false), // a file of that name
            ("*.log\n!keep.log", "a/keep.log", false),
            ("*.log\n!keep.log", "a/b.log", true),
            ("logs/\n!logs/keep.txt", "logs/keep.txt", true), // cannot come back out of an ignored folder
            ("/build", "build/a", true),
            ("/build", "src/build/a", false),
            ("a/**/b", "a/b", true),
            ("a/**/b", "a/x/y/b", true),
            ("a/**", "a/x", true),
            ("**/c", "x/y/c", true),
            ("*", "any/thing", true),
            ("a*b", "a/b", false),
            ("[a-c].txt", "b.txt", true),
            ("[!a-c].txt", "b.txt", false),
            ("[[:digit:]]x", "7x", true),
            ("[z-a]", "m", false),
            ("[z-a]", "z", true),
            ("[z-a]\nb.txt", "b.txt", true), // an odd pattern does not switch off the others
            ("[", "[", true),
            ("# note", "# note", false),
            ("\\# note", "# note", true),
            ("name  ", "name", true),
            ("name\\ ", "name ", true),
            ("\u{feff}first\r\nsecond\r\n", "second", true),
            ("caf?", "café", true),
        ] {
            assert_eq!(out(patterns, rel), want, "{patterns:?} on {rel:?}");
        }
    }

    #[test]
    fn a_crafted_pattern_is_not_slow() {
        let began = std::time::Instant::now();
        assert!(!out(&"*a".repeat(200), &"a".repeat(150)));
        assert!(!out(&format!("{}b", "**/".repeat(200)), &"a/".repeat(300)));
        assert!(began.elapsed().as_secs() < 5);
    }
}
