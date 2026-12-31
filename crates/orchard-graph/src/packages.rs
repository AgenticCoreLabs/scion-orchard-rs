//! Links of Java, C#, Go and Ruby. In these languages an import names a package, a namespace
//! or a file, and the names in it are then used without saying where they come from.
//!
//! The rules follow `src/graph/links.mjs` of the JavaScript version:
//!   Java   a type is the file `a/b/C.java`; `a.b.*` is the files of the folder `a/b`, looked
//!          for from the folder of the file and then from each folder above it; a name of
//!          the same package needs no import.
//!   C#     a namespace is every file that holds it. A name is looked for in the namespaces
//!          around it, then in those the file is `using`.
//!   Go     an import path is a folder below the nearest `go.mod`; a name of the same folder
//!          needs no import. Test files are not part of a package.
//!   Ruby   `require_relative` names a file, and all its names are then visible.
//!
//! Nothing is guessed. When two files have the name, or a call stands on a value whose class
//! the file does not say (`x.find()`), there is no link.

use crate::reader::packaged::NO_NAME;
use crate::types::{Piece, Reading, Ref};
use std::collections::{BTreeSet, HashMap, HashSet};

/// How many folders, pieces or names are followed upwards.
const UP_MAX: usize = 40;

pub fn is_packaged(language: Option<&str>) -> bool {
    matches!(language, Some("java" | "csharp" | "go" | "ruby"))
}

/// A link out of one file, before the places are nodes.
pub struct Found<'a> {
    pub kind: &'static str,
    pub from: &'a str,
    pub path: &'a str,
    pub qual: &'a str,
    pub rule: &'static str,
    pub line: usize,
}

type Place<'a> = (&'a str, &'a Piece);

struct File<'a> {
    /// Pieces of code with no piece around them, by name.
    top: HashMap<&'a str, &'a Piece>,
    by_qual: HashMap<&'a str, &'a Piece>,
}

/// The names of the files of one folder or one namespace. A name that two files have is None.
#[derive(Default)]
struct Names<'a> {
    files: BTreeSet<&'a str>,
    names: HashMap<&'a str, Option<Place<'a>>>,
}

impl<'a> Names<'a> {
    fn add(&mut self, name: &'a str, place: Place<'a>) {
        self.names
            .entry(name)
            .and_modify(|had| {
                if had.is_some_and(|h| h.0 != place.0) {
                    *had = None;
                }
            })
            .or_insert(Some(place));
    }

    fn get(&self, name: &str) -> Option<Place<'a>> {
        self.names.get(name).copied().flatten()
    }
}

pub struct Packages<'a> {
    files: HashMap<&'a str, File<'a>>,
    /// A folder with Java files -> the files and their top names.
    java: HashMap<&'a str, Names<'a>>,
    /// A folder with Go files -> the files, their top names and their methods.
    go: HashMap<&'a str, Names<'a>>,
    /// The last part of a Java folder -> the folders.
    java_ends: HashMap<&'a str, Vec<&'a str>>,
    /// The name of a Java file without its ending -> the files.
    java_types: HashMap<&'a str, Vec<&'a str>>,
    /// Folders that hold a go.mod.
    go_roots: HashSet<&'a str>,
    /// A namespace of C# -> its files and what stands directly in it.
    spaces: HashMap<&'a str, Names<'a>>,
}

fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn join(dir: &str, rest: &str) -> String {
    if dir.is_empty() {
        rest.to_string()
    } else if rest.is_empty() {
        dir.to_string()
    } else {
        format!("{dir}/{rest}")
    }
}

/// `path` ends in the whole parts of `tail`.
fn ends_in(path: &str, tail: &str) -> bool {
    path.strip_suffix(tail).is_some_and(|rest| rest.is_empty() || rest.ends_with('/'))
}

fn is_code(piece: &Piece) -> bool {
    matches!(piece.kind.as_str(), "function" | "class" | "method" | "variable" | "type")
}

fn is_type(piece: &Piece) -> bool {
    matches!(piece.kind.as_str(), "class" | "type")
}

/// The one place in `found`; None when there are two different ones.
fn only<'a>(found: impl IntoIterator<Item = Place<'a>>) -> Option<Place<'a>> {
    let mut one: Option<Place> = None;
    for place in found {
        if one.is_some_and(|o| o.0 != place.0 || o.1.qual != place.1.qual) {
            return None;
        }
        one = Some(place);
    }
    one
}

impl<'a> Packages<'a> {
    pub fn new(readings: impl Iterator<Item = (&'a str, &'a Reading)>, paths: impl Iterator<Item = &'a str>) -> Self {
        let mut p = Self {
            files: HashMap::new(),
            java: HashMap::new(),
            go: HashMap::new(),
            java_ends: HashMap::new(),
            java_types: HashMap::new(),
            go_roots: paths.filter(|x| ends_in(x, "go.mod")).map(dir_of).collect(),
            spaces: HashMap::new(),
        };
        for (path, reading) in readings {
            let language = reading.language.as_deref();
            if !is_packaged(language) {
                continue;
            }
            let mut file = File { top: HashMap::new(), by_qual: HashMap::new() };
            for piece in reading.pieces.iter().filter(|x| is_code(x)) {
                file.by_qual.entry(&piece.qual).or_insert(piece);
                if piece.parent.is_none() {
                    file.top.entry(&piece.name).or_insert(piece);
                }
            }
            // The test files of Go are not part of their package.
            let names = match language {
                Some("java") => Some(p.java.entry(dir_of(path)).or_default()),
                Some("go") if !path.ends_with("_test.go") => Some(p.go.entry(dir_of(path)).or_default()),
                _ => None,
            };
            if let Some(names) = names {
                names.files.insert(path);
                for piece in file.top.values() {
                    names.add(&piece.name, (path, piece));
                }
                for (qual, piece) in file.by_qual.iter().filter(|(_, x)| x.kind == "method" && language == Some("go")) {
                    names.add(qual, (path, piece));
                }
            }
            if let Some(name) = path.rsplit('/').next().and_then(|x| x.strip_suffix(".java")) {
                p.java_types.entry(name).or_default().push(path);
            }
            if language == Some("csharp") {
                for (qual, piece) in &file.by_qual {
                    if piece.kind == "type" {
                        p.spaces.entry(qual).or_default().files.insert(path);
                    } else if let Some(space) = piece.parent.as_deref().filter(|x| file.by_qual.get(x).is_some_and(|y| y.kind == "type")) {
                        p.spaces.entry(space).or_default().add(&piece.name, (path, piece));
                    }
                }
            }
            p.files.insert(path, file);
        }
        for dir in p.java.keys() {
            p.java_ends.entry(dir.rsplit('/').next().unwrap_or(dir)).or_default().push(dir);
        }
        p
    }

    /// The imports, calls and `extends` out of one file.
    pub fn links_of(&self, path: &'a str, reading: &'a Reading) -> Vec<Found<'a>> {
        let Some(own) = self.files.get(path) else { return Vec::new() };
        let language = reading.language.as_deref().unwrap_or("");
        let mut scope = Scope { all: self, path, own, language, binds: HashMap::new(), stars: Vec::new(), spaces: Vec::new(), bases: HashMap::new() };
        let mut out = Vec::new();
        for r in reading.refs.iter().filter(|r| r.kind == "import") {
            for file in scope.import(r) {
                if file != path {
                    out.push(Found { kind: "imports", from: "", path: file, qual: "", rule: "import-file", line: r.line });
                }
            }
        }
        for r in reading.refs.iter().filter(|r| r.kind == "extends") {
            scope.bases.entry(&r.from).or_default().push(r);
        }
        for r in &reading.refs {
            let (kind, rules) = match r.kind.as_str() {
                "call" => ("calls", ["call-same-file", "call-imported"]),
                "extends" => ("extends", ["extends-same-file", "extends-imported"]),
                _ => continue,
            };
            let hit = if kind == "extends" {
                // The class that extends does not stand in itself.
                let outer = own.by_qual.get(r.from.as_str()).and_then(|p| p.parent.as_deref()).unwrap_or("");
                scope.type_named(&r.name, r.on.as_deref(), outer).filter(|h| h.0 != path || h.1.qual != r.from)
            } else {
                scope.named(&r.name, r.on.as_deref(), &r.from)
            };
            if let Some((to, piece)) = hit {
                let rule = rules[usize::from(to != path)];
                out.push(Found { kind, from: &r.from, path: to, qual: &piece.qual, rule, line: r.line });
            }
        }
        out
    }

    fn java_type(&self, module: &str) -> Option<Place<'a>> {
        let name = module.rsplit('.').next()?;
        if name.len() == module.len() {
            return None; // a type of no package cannot be imported
        }
        let tail = format!("{}.java", module.replace('.', "/"));
        let mut fits = self.java_types.get(name)?.iter().copied().filter(|p| ends_in(p, &tail));
        let path = fits.next()?;
        if fits.next().is_some() {
            return None;
        }
        Some((path, self.files.get(path)?.top.get(name)?))
    }

    /// The folder of the package `rel` as the file in `from` sees it.
    fn java_folder(&self, from: &str, rel: &str) -> Option<&'a str> {
        let mut base = from;
        for _ in 0..UP_MAX {
            if let Some((key, _)) = self.java.get_key_value(join(base, rel).as_str()) {
                return Some(key);
            }
            if base.is_empty() {
                break;
            }
            base = dir_of(base);
        }
        // Another module of the project: the one folder that ends in the package.
        let mut fits = self.java_ends.get(rel.rsplit('/').next()?)?.iter().copied().filter(|d| ends_in(d, rel));
        fits.next().filter(|_| fits.next().is_none())
    }

    fn go_folder(&self, from: &str, module: &str) -> Option<&'a str> {
        let parts: Vec<&str> = module.split('/').collect();
        // A first part without a dot is the standard library.
        if parts.iter().any(|p| p.is_empty()) || !parts[0].contains('.') {
            return None;
        }
        let mut root = from;
        while !self.go_roots.contains(root) {
            if root.is_empty() {
                return None;
            }
            root = dir_of(root);
        }
        // go.mod says which part of the path is the module; the file text is not kept, so
        // every cut is tried and exactly one folder must fit. The top folder is no candidate:
        // every import of another project would fit it.
        let mut fits = (1..parts.len()).filter_map(|k| self.go.get_key_value(join(root, &parts[k..].join("/")).as_str()));
        let one = *fits.next()?.0;
        fits.next().is_none().then_some(one)
    }

    /// The member `name` of the class `class` in the file `path`.
    fn member(&self, path: &'a str, class: &str, name: &str, on_class: bool) -> Option<Place<'a>> {
        let file = self.files.get(path)?;
        let mut tries = vec![format!("{class}.{name}")];
        if path.ends_with(".rb") {
            // Name.x is a `def self.x`; Name.new runs `initialize`.
            tries.insert(usize::from(!on_class), format!("{class}.self.{name}"));
            if name == "new" && on_class {
                tries.push(format!("{class}.initialize"));
            }
        }
        tries.iter().find_map(|q| file.by_qual.get(q.as_str())).map(|piece| (path, *piece))
    }
}

/// What a name that an import brought stands for.
#[derive(Clone, Copy)]
enum Bind<'a> {
    Piece(Place<'a>),
    /// Go: a package, by its folder.
    Folder(&'a str),
    /// The import is there and names nothing of the project.
    Outside,
}

/// Where all names are visible: `import a.b.*`, `import static a.b.C.*`, a required file.
enum Star<'a> {
    Folder(&'a str),
    File(&'a str),
    Members(Place<'a>),
}

struct Scope<'a, 'p> {
    all: &'p Packages<'a>,
    path: &'a str,
    own: &'p File<'a>,

    language: &'a str,
    binds: HashMap<&'a str, Bind<'a>>,
    stars: Vec<Star<'a>>,
    spaces: Vec<&'a str>,
    bases: HashMap<&'a str, Vec<&'a Ref>>,
}

impl<'a> Scope<'a, '_> {
    /// Takes in one import. Returns the files it names.
    fn import(&mut self, r: &'a Ref) -> Vec<&'a str> {
        let Some(module) = r.module.as_deref() else { return Vec::new() };
        let all = self.all;
        match self.language {
            "java" if r.name == "*" => {
                if let Some(dir) = all.java_folder(dir_of(self.path), &module.replace('.', "/")) {
                    self.stars.push(Star::Folder(dir));
                    return all.java.get(dir).map(|x| x.files.iter().copied().collect()).unwrap_or_default();
                }
                // `import static a.b.C.*;`, `import a.b.Outer.*;`
                let Some(class) = self.java_place(module) else { return Vec::new() };
                self.stars.push(Star::Members(class));
                vec![class.0]
            }
            "java" => {
                let hit = self.java_place(module);
                self.binds.entry(&r.name).or_insert(hit.map_or(Bind::Outside, Bind::Piece));
                // The type is there and the member is no piece of it (a constant): the file is
                // still what the import names.
                hit.map(|h| h.0).or_else(|| module.rsplit_once('.').and_then(|(outer, _)| self.java_place(outer)).map(|h| h.0)).into_iter().collect()
            }
            "go" => {
                let hit = all.go_folder(dir_of(self.path), module);
                if !r.name.is_empty() {
                    let local = r.as_name.as_deref().unwrap_or(&r.name);
                    self.binds.entry(local).or_insert(hit.map_or(Bind::Outside, Bind::Folder));
                }
                hit.and_then(|dir| all.go.get(dir)).map(|x| x.files.iter().copied().collect()).unwrap_or_default()
            }
            "csharp" => {
                let class = || {
                    let (space, name) = module.rsplit_once('.')?;
                    all.spaces.get(space)?.get(name)
                };
                if r.name == "*" {
                    if let Some((space, names)) = all.spaces.get_key_value(module) {
                        self.spaces.push(space);
                        return names.files.iter().copied().collect();
                    }
                    // using static A.B.C;
                    let Some(hit) = class() else { return Vec::new() };
                    self.stars.push(Star::Members(hit));
                    return vec![hit.0];
                }
                let hit = class();
                if let Some(local) = r.as_name.as_deref() {
                    self.binds.entry(local).or_insert(hit.map_or(Bind::Outside, Bind::Piece));
                }
                hit.map(|h| h.0).into_iter().collect()
            }
            "ruby" if r.name == "*" => {
                let mut stack: Vec<&str> = dir_of(self.path).split('/').filter(|p| !p.is_empty()).collect();
                for part in module.split('/') {
                    match part {
                        "" | "." => {}
                        ".." => {
                            if stack.pop().is_none() {
                                return Vec::new();
                            }
                        }
                        other => stack.push(other),
                    }
                }
                let mut file = stack.join("/");
                if !file.ends_with(".rb") {
                    file.push_str(".rb");
                }
                match all.files.get_key_value(file.as_str()) {
                    Some((file, _)) if *file != self.path => {
                        self.stars.push(Star::File(file));
                        vec![file]
                    }
                    _ => Vec::new(),
                }
            }
            _ => Vec::new(),
        }
    }

    /// `a.b.C`, `a.b.Outer.Inner` or `a.b.C.member`.
    fn java_place(&self, module: &str) -> Option<Place<'a>> {
        let mut cut = module.len();
        for _ in 0..UP_MAX {
            if let Some(class) = self.all.java_type(&module[..cut]) {
                let Some(rest) = module[cut..].strip_prefix('.') else { return Some(class) };
                return self.all.member(class.0, &class.1.qual, rest, true);
            }
            cut = module[..cut].rfind('.')?;
        }
        None
    }

    /// The pieces around the piece `from`, from the inside out, with itself first.
    fn around(&self, from: &str) -> impl Iterator<Item = &'a Piece> + '_ {
        let first = self.own.by_qual.get(from).copied();
        std::iter::successors(first, |p| p.parent.as_deref().and_then(|q| self.own.by_qual.get(q)).copied()).take(UP_MAX)
    }

    fn class_of(&self, from: &str) -> Option<&'a Piece> {
        self.around(from).find(|p| p.kind == "class")
    }

    fn own_place(&self, qual: &str) -> Option<Place<'a>> {
        self.own.by_qual.get(qual).map(|p| (self.path, *p))
    }

    /// A member of a class of this file, else of a class it extends.
    fn in_class(&self, class: &'a Piece, name: &str, own_too: bool, on_class: bool) -> Option<Place<'a>> {
        if own_too {
            if let Some(hit) = self.all.member(self.path, &class.qual, name, on_class) {
                return Some(hit);
            }
        }
        for r in self.bases.get(class.qual.as_str()).into_iter().flatten() {
            // Never through the class itself: `class A extends A` in a broken file.
            let base = self.type_named(&r.name, r.on.as_deref(), class.parent.as_deref().unwrap_or(""));
            // `new Base()` means the class, not the maker that stands in it.
            let base = base.filter(|b| (b.1.qual != class.qual || b.0 != self.path) && b.1.name != name);
            if let Some(hit) = base.and_then(|b| self.all.member(b.0, &b.1.qual, name, on_class)) {
                return Some(hit);
            }
        }
        None
    }

    /// A name of the namespaces around `from`, then of those this file is `using`.
    fn csharp_name(&self, name: &str, from: &str) -> Option<Place<'a>> {
        if let Some(space) = self.around(from).find(|p| p.kind == "type") {
            let mut ns = space.qual.as_str();
            loop {
                if let Some(hit) = self.own_place(&format!("{ns}.{name}")).filter(|h| h.1.kind != "type") {
                    return Some(hit);
                }
                if let Some(names) = self.all.spaces.get(ns) {
                    if names.names.contains_key(name) {
                        return names.get(name); // None: two files have it
                    }
                }
                let Some((outer, _)) = ns.rsplit_once('.') else { break };
                ns = outer;
            }
        }
        only(self.spaces.iter().filter_map(|s| self.all.spaces.get(s)?.get(name)))
    }

    /// A name with nothing before it.
    fn bare(&self, name: &str, from: &str) -> Option<Place<'a>> {
        if self.language != "go" {
            // A bare call in a class means a method of that class, or of one around it.
            for class in self.around(from).filter(|p| p.kind == "class") {
                let on_class = self.around(from).next().is_some_and(|p| p.name.starts_with("self."));
                if let Some(hit) = self.in_class(class, name, true, on_class) {
                    return Some(hit);
                }
            }
        }
        self.outer(name, from)
    }

    /// A name of the file, of an import, of the package, or of a file that is visible whole.
    fn outer(&self, name: &str, from: &str) -> Option<Place<'a>> {
        if self.language == "csharp" {
            if let Some(hit) = self.csharp_name(name, from) {
                return Some(hit);
            }
        }
        if self.language == "ruby" {
            let dotted = name.replace("::", ".");
            // A constant is looked for in the modules around it, from the inside out.
            let around: Vec<&str> = self.around(from).filter(|p| p.kind == "class").map(|p| p.qual.as_str()).chain([""]).collect();
            let files = || {
                std::iter::once(self.path).chain(self.stars.iter().filter_map(|s| match s {
                    Star::File(f) => Some(*f),
                    _ => None,
                }))
            };
            for outer in around {
                let qual = if outer.is_empty() { dotted.clone() } else { format!("{outer}.{dotted}") };
                let mut fits = files().filter_map(|f| self.all.files.get(f)?.by_qual.get(qual.as_str()).map(|p| (f, *p)));
                if let Some(hit) = fits.next() {
                    // This file comes first. Of the others, exactly one must have it.
                    return (hit.0 == self.path || fits.next().is_none()).then_some(hit);
                }
            }
            return None;
        }
        if let Some(hit) = self.own.top.get(name) {
            return Some((self.path, hit));
        }
        if let Some(bind) = self.binds.get(name) {
            return match bind {
                Bind::Piece(place) => Some(*place),
                _ => None,
            };
        }
        let beside = match self.language {
            "java" => self.all.java.get(dir_of(self.path)),
            "go" => self.all.go.get(dir_of(self.path)),
            _ => None,
        };
        if let Some(names) = beside {
            if names.names.contains_key(name) {
                return names.get(name);
            }
        }
        only(self.stars.iter().filter_map(|s| match s {
            Star::Folder(dir) => self.all.java.get(dir)?.get(name),
            // Its maker has the name of the class and is no member that an import brings.
            Star::Members(class) if class.1.name == name => None,
            Star::Members(class) => self.all.member(class.0, &class.1.qual, name, true),
            Star::File(_) => None,
        }))
    }

    /// The class or namespace that `on.name` stands for.
    fn type_named(&self, name: &str, on: Option<&str>, from: &str) -> Option<Place<'a>> {
        if self.language == "go" {
            return self.named(name, on, from).filter(|p| is_type(p.1));
        }
        let full = on.map_or_else(|| name.to_string(), |on| format!("{on}.{name}"));
        if self.language == "ruby" {
            return self.outer(&full, from).filter(|p| is_type(p.1));
        }
        let (first, rest) = full.split_once('.').map_or((full.as_str(), None), |(a, b)| (a, Some(b)));
        // A class in a class around this one comes before the names of the file.
        let nested = self.around(from).filter(|p| p.kind == "class").find_map(|p| self.own_place(&format!("{}.{first}", p.qual)).filter(|h| is_type(h.1)));
        let mut hit = nested.or_else(|| self.outer(first, from)).filter(|p| is_type(p.1));
        if let (Some(place), Some(rest)) = (hit, rest) {
            hit = self.all.member(place.0, &place.1.qual, rest, true).filter(|p| is_type(p.1));
        }
        hit.or_else(|| match self.language {
            // Written out in full, with no import.
            "java" => self.java_place(&full).filter(|p| is_type(p.1)),
            "csharp" => {
                let (space, name) = full.rsplit_once('.')?;
                self.all.spaces.get(space)?.get(name)
            }
            _ => None,
        })
    }

    fn named(&self, name: &str, on: Option<&str>, from: &str) -> Option<Place<'a>> {
        let Some(on) = on else {
            // A class may stand in the class that uses it: `new Inner()`.
            return self.bare(name, from);
        };
        if on == NO_NAME {
            return None;
        }
        let class = self.class_of(from);
        let on_class = self.around(from).next().is_some_and(|p| p.name.starts_with("self."));
        match (self.language, on) {
            ("java" | "csharp", "this") | ("ruby", "self") => return self.in_class(class?, name, true, on_class),
            ("java", "super") | ("csharp", "base") => return self.in_class(class?, name, false, on_class),
            _ => {}
        }
        if self.language == "go" {
            // `func (s *Server) run()`: s is a Server here.
            let method = self.own.by_qual.get(from).filter(|p| p.kind == "method");
            if let Some(kind) = method.filter(|p| go_receiver(&p.sig) == Some(on)).and_then(|p| p.parent.as_deref()) {
                let qual = format!("{kind}.{name}");
                return self.own_place(&qual).or_else(|| self.all.go.get(dir_of(self.path))?.get(&qual));
            }
            return match self.binds.get(on)? {
                Bind::Folder(dir) => self.all.go.get(dir)?.get(name).filter(|p| p.1.exported && p.1.kind != "method"),
                _ => None,
            };
        }
        let (outer, last) = on.rsplit_once('.').map_or((None, on), |(a, b)| (Some(a), b));
        let place = self.type_named(last, outer, from)?;
        if place.0 == self.path {
            if let Some(class) = self.own.by_qual.get(place.1.qual.as_str()) {
                if class.kind == "class" {
                    return self.in_class(class, name, true, true);
                }
            }
        }
        self.all.member(place.0, &place.1.qual, name, true)
    }
}

/// The name of the receiver in `func (s *Server) run()`.
fn go_receiver(sig: &str) -> Option<&str> {
    let inside = sig.strip_prefix("func")?.trim_start().strip_prefix('(')?.split(')').next()?;
    let mut words = inside.split_whitespace();
    let name = words.next()?;
    words.next().filter(|_| !name.starts_with('*') && name != "_").map(|_| name)
}
