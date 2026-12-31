//! Which paths a change may name, and what the files of a line are after it. The rules are
//! those of `src/door/checks.mjs` of the JavaScript version.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use orchard_core::change::ChangeEntry;
use orchard_core::errors::{fail, ErrorCode, Result};
use orchard_core::tree::FlatFile;

pub type Files = BTreeMap<String, FlatFile>;

/// Characters that a person does not see, and that some systems leave out of a name.
const fn unseen(c: char) -> bool {
    matches!(c, '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{206a}'..='\u{206f}' | '\u{feff}')
}

/// Would Windows or macOS open this name as the folder of Git or of Orchard?
fn reads_as_tool_folder(part: &str) -> bool {
    let name: String = part.chars().filter(|c| !unseen(*c)).collect::<String>().to_lowercase();
    let name = name.split(':').next().unwrap_or("").trim_end_matches(['.', ' ']);
    let short = |start: &str| name.strip_prefix(start).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    name == ".git" || name == ".orchard" || short("git~") || short("orchar~")
}

/// The names Windows keeps for devices, also with an ending: `con`, `nul.txt`, `com1`.
fn is_device(part: &str) -> bool {
    let low = part.to_lowercase();
    let name = low.split('.').next().unwrap_or("");
    let port = |start: &str| name.strip_prefix(start).is_some_and(|n| n.chars().count() == 1 && n.chars().all(|c| c.is_ascii_digit() || "¹²³".contains(c)));
    matches!(name, "con" | "prn" | "aux" | "nul" | "conin$" | "conout$") || port("com") || port("lpt")
}

/// Is a name in the usual Unicode form (NFC)? Looks at neighbours, which is how the names
/// that macOS makes differ from it.
fn usual_form(part: &str) -> bool {
    let mut before = None;
    for c in part.chars() {
        let n = c as u32;
        if n >= 0x300 {
            if OTHER_FORM.iter().any(|(a, b)| (*a..=*b).contains(&n)) {
                return false;
            }
            if let Some(p) = before {
                let p: char = p;
                let hangul = (0x1100..=0x1112).contains(&(p as u32)) && (0x1161..=0x1175).contains(&n)
                    || (0xac00..=0xd7a3).contains(&(p as u32)) && (p as u32 - 0xac00).is_multiple_of(28) && (0x11a8..=0x11c2).contains(&n);
                if hangul || JOINS.binary_search_by_key(&c, |j| j.0).is_ok_and(|i| JOINS[i].1.contains(p)) {
                    return false;
                }
            }
        }
        before = Some(c);
    }
    true
}

/// Why a path is not taken, or `None`. `portable`: the setting `paths.portable`, which keeps
/// every name one that Windows, macOS and Linux can all hold.
pub fn path_problem(path: &str, portable: bool) -> Option<String> {
    for part in path.split('/') {
        let low = part.to_lowercase();
        if low == ".git" || low == ".orchard" {
            return Some(format!("\"{path}\" lies inside \"{part}\", which belongs to the tools, not to the project"));
        }
        if reads_as_tool_folder(part) {
            let shown: String = part.chars().map(|c| if unseen(c) { '?' } else { c }).collect();
            return Some(format!("\"{path}\" has the name \"{shown}\", which Windows or macOS reads as \".git\" or \".orchard\", the folders of the tools"));
        }
        if !portable {
            continue;
        }
        if part.chars().any(|c| c < ' ' || c == '\u{7f}') {
            return Some(format!("\"{path}\" has a control character in a name"));
        }
        if part.contains(['\\', ':', '*', '?', '"', '<', '>', '|']) {
            return Some(format!("\"{path}\" has a character (one of \\ : * ? \" < > |) that Windows cannot hold in a file name"));
        }
        if is_device(part) {
            return Some(format!("\"{path}\" uses the name \"{part}\", which Windows keeps for devices"));
        }
        if part.ends_with(['.', ' ']) {
            return Some(format!("\"{path}\" has a name that ends in a dot or a space"));
        }
        if !usual_form(part) {
            return Some(format!("\"{path}\" is not in the usual Unicode form (NFC); macOS and Linux would treat it as another name"));
        }
    }
    None
}

/// Why a path of a store is not written to the disk of this computer, or `None`. On Windows a
/// name such as `C:/x` or `a\..\..\x` leads out of the folder; elsewhere it is only a name.
pub fn unsafe_here(path: &str) -> Option<String> {
    path_problem(path, cfg!(windows))
}

fn starts_of(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(|(i, _)| &path[..i]).chain([path])
}

/// Two names that differ only in upper and lower case, one of them brought in by this change.
pub fn case_clash(files: &Files, entries: &[ChangeEntry]) -> Option<String> {
    let mut spelled: HashMap<String, (&str, &str)> = HashMap::new();
    for e in entries.iter().filter(|e| e.hash.is_some()) {
        for at in starts_of(&e.path) {
            match spelled.get(&at.to_lowercase()) {
                Some((have, _)) if *have != at => {
                    return Some(format!("\"{}\" and \"{have}\" differ only in upper and lower case; Windows and macOS cannot hold both", e.path));
                }
                Some(_) => {}
                None => {
                    spelled.insert(at.to_lowercase(), (at, &e.path));
                }
            }
        }
    }
    if spelled.is_empty() {
        return None;
    }
    let deleted: BTreeSet<&str> = entries.iter().filter(|e| e.hash.is_none()).map(|e| e.path.as_str()).collect();
    for f in files.keys().filter(|f| !deleted.contains(f.as_str())) {
        for at in starts_of(f) {
            if let Some((have, path)) = spelled.get(&at.to_lowercase()).filter(|(have, _)| *have != at) {
                let _ = have;
                return Some(format!("\"{path}\" and the stored \"{at}\" differ only in upper and lower case; Windows and macOS cannot hold both"));
            }
        }
    }
    None
}

/// The files after a change. A name cannot be a file and a folder at once.
pub fn apply(files: &Files, entries: &[ChangeEntry]) -> Result<Files> {
    let mut out = files.clone();
    for e in entries {
        match &e.hash {
            None => {
                out.remove(&e.path);
            }
            Some(h) => {
                out.insert(e.path.clone(), FlatFile { path: e.path.clone(), mode: e.mode as u64, hash: h.clone() });
            }
        }
    }
    for e in entries.iter().filter(|e| e.hash.is_some()) {
        let below = format!("{}/", e.path);
        let under = out.range(below.clone()..).next().is_some_and(|(p, _)| p.starts_with(&below));
        if under || starts_of(&e.path).any(|p| p != e.path && out.contains_key(p)) {
            return fail(ErrorCode::BadPath, format!("\"{}\" cannot stand there: one name is a file and a folder at once", e.path));
        }
    }
    Ok(out)
}

/// The setting `guard.shrink_percent`: does a change take away more of the files than that?
pub fn deletes_many(before: &Files, after: &Files, percent: i64) -> bool {
    let (had, left) = (before.len() as i64, after.len() as i64);
    percent > 0 && had >= 10 && (had - left) * 100 > had * percent
}

/// Marks, each with the letters it makes one character with.
const JOINS: [(char, &str); 72] = [
    ('\u{300}', "AEIOUaeiou\u{dc}\u{fc}Nn\u{415}\u{418}\u{435}\u{438}\u{112}\u{113}\u{14c}\u{14d}Ww\u{c2}\u{e2}\u{102}\u{103}\u{ca}\u{ea}\u{d4}\u{f4}\u{1a0}\u{1a1}\u{1af}\u{1b0}Yy\u{1f00}\u{1f01}\u{1f08}\u{1f09}\u{1f10}\u{1f11}\u{1f18}\u{1f19}\u{1f20}\u{1f21}\u{1f28}\u{1f29}\u{1f30}\u{1f31}\u{1f38}\u{1f39}\u{1f40}\u{1f41}\u{1f48}\u{1f49}\u{1f50}\u{1f51}\u{1f59}\u{1f60}\u{1f61}\u{1f68}\u{1f69}\u{3b1}\u{3b5}\u{3b7}\u{3b9}\u{3bf}\u{3c5}\u{3c9}\u{391}\u{395}\u{397}\u{1fbf}\u{3ca}\u{399}\u{1ffe}\u{3cb}\u{3a5}\u{a8}\u{39f}\u{3a9}"),
    ('\u{301}', "AEIOUYaeiouyCcLlNnRrSsZz\u{dc}\u{fc}Gg\u{c5}\u{e5}\u{c6}\u{e6}\u{d8}\u{f8}\u{a8}\u{391}\u{395}\u{397}\u{399}\u{39f}\u{3a5}\u{3a9}\u{3ca}\u{3b1}\u{3b5}\u{3b7}\u{3b9}\u{3cb}\u{3bf}\u{3c5}\u{3c9}\u{3d2}\u{413}\u{41a}\u{433}\u{43a}\u{c7}\u{e7}\u{112}\u{113}\u{cf}\u{ef}KkMm\u{d5}\u{f5}\u{14c}\u{14d}Pp\u{168}\u{169}Ww\u{c2}\u{e2}\u{102}\u{103}\u{ca}\u{ea}\u{d4}\u{f4}\u{1a0}\u{1a1}\u{1af}\u{1b0}\u{1f00}\u{1f01}\u{1f08}\u{1f09}\u{1f10}\u{1f11}\u{1f18}\u{1f19}\u{1f20}\u{1f21}\u{1f28}\u{1f29}\u{1f30}\u{1f31}\u{1f38}\u{1f39}\u{1f40}\u{1f41}\u{1f48}\u{1f49}\u{1f50}\u{1f51}\u{1f59}\u{1f60}\u{1f61}\u{1f68}\u{1f69}\u{1fbf}\u{1ffe}"),
    ('\u{302}', "AEIOUaeiouCcGgHhJjSsWwYyZz\u{1ea0}\u{1ea1}\u{1eb8}\u{1eb9}\u{1ecc}\u{1ecd}"),
    ('\u{303}', "ANOanoIiUuVv\u{c2}\u{e2}\u{102}\u{103}Ee\u{ca}\u{ea}\u{d4}\u{f4}\u{1a0}\u{1a1}\u{1af}\u{1b0}Yy"),
    ('\u{304}', "AaEeIiOoUu\u{dc}\u{fc}\u{c4}\u{e4}\u{226}\u{227}\u{c6}\u{e6}\u{1ea}\u{1eb}\u{d6}\u{f6}\u{d5}\u{f5}\u{22e}\u{22f}Yy\u{418}\u{438}\u{423}\u{443}Gg\u{1e36}\u{1e37}\u{1e5a}\u{1e5b}\u{3b1}\u{391}\u{3b9}\u{399}\u{3c5}\u{3a5}"),
    ('\u{306}', "AaEeGgIiOoUu\u{423}\u{418}\u{438}\u{443}\u{416}\u{436}\u{410}\u{430}\u{415}\u{435}\u{228}\u{229}\u{1ea0}\u{1ea1}\u{3b1}\u{391}\u{3b9}\u{399}\u{3c5}\u{3a5}"),
    ('\u{307}', "CcEeGgIZzAaOoBbDdFfHhMmNnPpRrSs\u{15a}\u{15b}\u{160}\u{161}\u{1e62}\u{1e63}TtWwXxYy\u{17f}\u{105d2}\u{105da}"),
    ('\u{308}', "AEIOUaeiouyY\u{399}\u{3a5}\u{3b9}\u{3c5}\u{3d2}\u{415}\u{406}\u{435}\u{456}\u{410}\u{430}\u{4d8}\u{4d9}\u{416}\u{436}\u{417}\u{437}\u{418}\u{438}\u{41e}\u{43e}\u{4e8}\u{4e9}\u{42d}\u{44d}\u{423}\u{443}\u{427}\u{447}\u{42b}\u{44b}Hh\u{d5}\u{f5}\u{16a}\u{16b}WwXxt"),
    ('\u{309}', "Aa\u{c2}\u{e2}\u{102}\u{103}Ee\u{ca}\u{ea}IiOo\u{d4}\u{f4}\u{1a0}\u{1a1}Uu\u{1af}\u{1b0}Yy"),
    ('\u{30a}', "AaUuwy"),
    ('\u{30b}', "OoUu\u{423}\u{443}"),
    ('\u{30c}', "CcDdEeLlNnRrSsTtZzAaIiOoUu\u{dc}\u{fc}GgKk\u{1b7}\u{292}jHh"),
    ('\u{30f}', "AaEeIiOoRrUu\u{474}\u{475}"),
    ('\u{311}', "AaEeIiOoRrUu"),
    ('\u{313}', "\u{3b1}\u{391}\u{3b5}\u{395}\u{3b7}\u{397}\u{3b9}\u{399}\u{3bf}\u{39f}\u{3c5}\u{3c9}\u{3a9}\u{3c1}"),
    ('\u{314}', "\u{3b1}\u{391}\u{3b5}\u{395}\u{3b7}\u{397}\u{3b9}\u{399}\u{3bf}\u{39f}\u{3c5}\u{3a5}\u{3c9}\u{3a9}\u{3c1}\u{3a1}"),
    ('\u{31b}', "OoUu"),
    ('\u{323}', "BbDdHhKkLlMmNnRrSsTtVvWwZzAaEeIiOo\u{1a0}\u{1a1}Uu\u{1af}\u{1b0}Yy"),
    ('\u{324}', "Uu"),
    ('\u{325}', "Aa"),
    ('\u{326}', "SsTt"),
    ('\u{327}', "CcGgKkLlNnRrSsTtEeDdHh"),
    ('\u{328}', "AaEeIiUuOo"),
    ('\u{32d}', "DdEeLlNnTtUu"),
    ('\u{32e}', "Hh"),
    ('\u{330}', "EeIiUu"),
    ('\u{331}', "BbDdKkLlNnRrTtZzh"),
    ('\u{338}', "\u{2190}\u{2192}\u{2194}\u{21d0}\u{21d4}\u{21d2}\u{2203}\u{2208}\u{220b}\u{2223}\u{2225}\u{223c}\u{2243}\u{2245}\u{2248}=\u{2261}\u{224d}<>\u{2264}\u{2265}\u{2272}\u{2273}\u{2276}\u{2277}\u{227a}\u{227b}\u{2282}\u{2283}\u{2286}\u{2287}\u{22a2}\u{22a8}\u{22a9}\u{22ab}\u{227c}\u{227d}\u{2291}\u{2292}\u{22b2}\u{22b3}\u{22b4}\u{22b5}"),
    ('\u{342}', "\u{1f00}\u{1f01}\u{1f08}\u{1f09}\u{1f20}\u{1f21}\u{1f28}\u{1f29}\u{1f30}\u{1f31}\u{1f38}\u{1f39}\u{1f50}\u{1f51}\u{1f59}\u{1f60}\u{1f61}\u{1f68}\u{1f69}\u{3b1}\u{a8}\u{3b7}\u{1fbf}\u{3b9}\u{3ca}\u{1ffe}\u{3c5}\u{3cb}\u{3c9}"),
    ('\u{345}', "\u{1f00}\u{1f01}\u{1f02}\u{1f03}\u{1f04}\u{1f05}\u{1f06}\u{1f07}\u{1f08}\u{1f09}\u{1f0a}\u{1f0b}\u{1f0c}\u{1f0d}\u{1f0e}\u{1f0f}\u{1f20}\u{1f21}\u{1f22}\u{1f23}\u{1f24}\u{1f25}\u{1f26}\u{1f27}\u{1f28}\u{1f29}\u{1f2a}\u{1f2b}\u{1f2c}\u{1f2d}\u{1f2e}\u{1f2f}\u{1f60}\u{1f61}\u{1f62}\u{1f63}\u{1f64}\u{1f65}\u{1f66}\u{1f67}\u{1f68}\u{1f69}\u{1f6a}\u{1f6b}\u{1f6c}\u{1f6d}\u{1f6e}\u{1f6f}\u{1f70}\u{3b1}\u{3ac}\u{1fb6}\u{391}\u{1f74}\u{3b7}\u{3ae}\u{1fc6}\u{397}\u{1f7c}\u{3c9}\u{3ce}\u{1ff6}\u{3a9}"),
    ('\u{653}', "\u{627}"),
    ('\u{654}', "\u{627}\u{648}\u{64a}\u{6d5}\u{6c1}\u{6d2}"),
    ('\u{655}', "\u{627}"),
    ('\u{93c}', "\u{928}\u{930}\u{933}"),
    ('\u{9be}', "\u{9c7}"),
    ('\u{9d7}', "\u{9c7}"),
    ('\u{b3e}', "\u{b47}"),
    ('\u{b56}', "\u{b47}"),
    ('\u{b57}', "\u{b47}"),
    ('\u{bbe}', "\u{bc6}\u{bc7}"),
    ('\u{bd7}', "\u{b92}\u{bc6}"),
    ('\u{c56}', "\u{c46}"),
    ('\u{cc2}', "\u{cc6}"),
    ('\u{cd5}', "\u{cbf}\u{cc6}\u{cca}"),
    ('\u{cd6}', "\u{cc6}"),
    ('\u{d3e}', "\u{d46}\u{d47}"),
    ('\u{d57}', "\u{d46}"),
    ('\u{dca}', "\u{dd9}\u{ddc}"),
    ('\u{dcf}', "\u{dd9}"),
    ('\u{ddf}', "\u{dd9}"),
    ('\u{102e}', "\u{1025}"),
    ('\u{1b35}', "\u{1b05}\u{1b07}\u{1b09}\u{1b0b}\u{1b0d}\u{1b11}\u{1b3a}\u{1b3c}\u{1b3e}\u{1b3f}\u{1b42}"),
    ('\u{3099}', "\u{304b}\u{304d}\u{304f}\u{3051}\u{3053}\u{3055}\u{3057}\u{3059}\u{305b}\u{305d}\u{305f}\u{3061}\u{3064}\u{3066}\u{3068}\u{306f}\u{3072}\u{3075}\u{3078}\u{307b}\u{3046}\u{309d}\u{30ab}\u{30ad}\u{30af}\u{30b1}\u{30b3}\u{30b5}\u{30b7}\u{30b9}\u{30bb}\u{30bd}\u{30bf}\u{30c1}\u{30c4}\u{30c6}\u{30c8}\u{30cf}\u{30d2}\u{30d5}\u{30d8}\u{30db}\u{30a6}\u{30ef}\u{30f0}\u{30f1}\u{30f2}\u{30fd}"),
    ('\u{309a}', "\u{306f}\u{3072}\u{3075}\u{3078}\u{307b}\u{30cf}\u{30d2}\u{30d5}\u{30d8}\u{30db}"),
    ('\u{110ba}', "\u{11099}\u{1109b}\u{110a5}"),
    ('\u{11127}', "\u{11131}\u{11132}"),
    ('\u{1133e}', "\u{11347}"),
    ('\u{11357}', "\u{11347}"),
    ('\u{113b8}', "\u{113c2}"),
    ('\u{113bb}', "\u{11384}"),
    ('\u{113c2}', "\u{1138b}\u{113c2}"),
    ('\u{113c9}', "\u{11382}\u{11390}\u{113c2}"),
    ('\u{114b0}', "\u{114b9}"),
    ('\u{114ba}', "\u{114b9}"),
    ('\u{114bd}', "\u{114b9}"),
    ('\u{115af}', "\u{115b8}\u{115b9}"),
    ('\u{11930}', "\u{11935}"),
    ('\u{1611e}', "\u{1611e}"),
    ('\u{1611f}', "\u{1611e}\u{16129}\u{16121}\u{16122}"),
    ('\u{16120}', "\u{1611e}\u{16121}"),
    ('\u{16129}', "\u{1611e}"),
    ('\u{16d67}', "\u{16d67}\u{16d63}\u{16d69}"),
];

/// Characters that have a usual form of their own.
const OTHER_FORM: [(u32, u32); 73] = [
    (0x340, 0x341), (0x343, 0x344), (0x374, 0x374), (0x37e, 0x37e), (0x387, 0x387), (0x958, 0x95f), (0x9dc, 0x9dd),
    (0x9df, 0x9df), (0xa33, 0xa33), (0xa36, 0xa36), (0xa59, 0xa5b), (0xa5e, 0xa5e), (0xb5c, 0xb5d), (0xf43, 0xf43),
    (0xf4d, 0xf4d), (0xf52, 0xf52), (0xf57, 0xf57), (0xf5c, 0xf5c), (0xf69, 0xf69), (0xf73, 0xf73), (0xf75, 0xf76),
    (0xf78, 0xf78), (0xf81, 0xf81), (0xf93, 0xf93), (0xf9d, 0xf9d), (0xfa2, 0xfa2), (0xfa7, 0xfa7), (0xfac, 0xfac),
    (0xfb9, 0xfb9), (0x1f71, 0x1f71), (0x1f73, 0x1f73), (0x1f75, 0x1f75), (0x1f77, 0x1f77), (0x1f79, 0x1f79),
    (0x1f7b, 0x1f7b), (0x1f7d, 0x1f7d), (0x1fbb, 0x1fbb), (0x1fbe, 0x1fbe), (0x1fc9, 0x1fc9), (0x1fcb, 0x1fcb),
    (0x1fd3, 0x1fd3), (0x1fdb, 0x1fdb), (0x1fe3, 0x1fe3), (0x1feb, 0x1feb), (0x1fee, 0x1fef), (0x1ff9, 0x1ff9),
    (0x1ffb, 0x1ffb), (0x1ffd, 0x1ffd), (0x2000, 0x2001), (0x2126, 0x2126), (0x212a, 0x212b), (0x2329, 0x232a),
    (0x2adc, 0x2adc), (0xf900, 0xfa0d), (0xfa10, 0xfa10), (0xfa12, 0xfa12), (0xfa15, 0xfa1e), (0xfa20, 0xfa20),
    (0xfa22, 0xfa22), (0xfa25, 0xfa26), (0xfa2a, 0xfa6d), (0xfa70, 0xfad9), (0xfb1d, 0xfb1d), (0xfb1f, 0xfb1f),
    (0xfb2a, 0xfb36), (0xfb38, 0xfb3c), (0xfb3e, 0xfb3e), (0xfb40, 0xfb41), (0xfb43, 0xfb44), (0xfb46, 0xfb4e),
    (0x1d15e, 0x1d164), (0x1d1bb, 0x1d1c0), (0x2f800, 0x2fa1d),
];

#[cfg(test)]
mod tests {
    use super::*;
    use orchard_core::change::FileMode;

    #[test]
    fn a_portable_path_is_one_that_every_system_can_hold() {
        for bad in ["a/CON", "nul.txt", "x/com1.log", "a:b", "what?", "end.", "sp ", "a\u{1}b", "cafe\u{301}.md", "\u{212b}", ".git/x", "GIT~1/hooks", ".g\u{200c}it/x", ".git. /x"] {
            assert!(path_problem(bad, true).is_some(), "{bad:?}");
        }
        for good in ["src/app.js", "café.md", "console.log", "com10", "한글.txt", ".github/x", ".gitignore", "a.b.c"] {
            assert_eq!(path_problem(good, true), None, "{good:?}");
        }
        assert_eq!(path_problem("a:b", false), None);
        assert!(path_problem(".GIT/x", false).is_some());
    }

    #[test]
    fn names_that_differ_only_in_case_clash_unless_the_old_one_goes() {
        let entry = |p: &str, there: bool| ChangeEntry { path: p.into(), hash: there.then(|| "f".into()), mode: FileMode::File };
        let files = apply(&Files::new(), &[entry("Docs/a.md", true)]).unwrap();
        assert!(case_clash(&files, &[entry("docs/b.md", true)]).is_some());
        assert_eq!(case_clash(&files, &[entry("docs/a.md", true), entry("Docs/a.md", false)]), None);
        assert_eq!(case_clash(&files, &[entry("Docs/b.md", true)]), None);
        assert!(apply(&files, &[entry("Docs", true)]).is_err());
    }
}
