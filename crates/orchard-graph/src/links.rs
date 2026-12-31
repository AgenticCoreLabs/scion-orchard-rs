use crate::packages::{is_packaged, Packages};
use crate::types::{Evidence, Link, Node, Reading};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Every file path of the project, also by its last part (`Program.java`), so that a path that
/// is only known by its end is found without a walk over all files.
#[derive(Default)]
struct FileIndex<'a> {
    all: HashSet<&'a str>,
    by_base: HashMap<&'a str, Vec<&'a str>>,
}

impl<'a> FromIterator<&'a str> for FileIndex<'a> {
    fn from_iter<I: IntoIterator<Item = &'a str>>(paths: I) -> Self {
        let mut index = Self::default();
        for path in paths {
            if index.all.insert(path) {
                index.by_base.entry(base_of(path)).or_default().push(path);
            }
        }
        index
    }
}

impl<'a> FileIndex<'a> {
    fn contains(&self, path: &str) -> bool {
        self.all.contains(path)
    }

    /// The files whose path is `tail`, or ends in `/tail`.
    fn ending_in<'s>(&'s self, tail: &'s str) -> impl Iterator<Item = &'a str> + 's {
        self.by_base.get(base_of(tail)).into_iter().flatten().copied().filter(move |path| {
            path.strip_suffix(tail).is_some_and(|rest| rest.is_empty() || rest.ends_with('/'))
        })
    }
}

fn base_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Resolve a relative import module path against `from_path` into a file path present in `all_files`.
fn resolve_module_path(from_path: &str, module: &str, all_files: &FileIndex) -> Option<String> {
    let clean = module.trim();
    if clean.is_empty() {
        return None;
    }

    // Direct match
    if all_files.contains(clean) {
        return Some(clean.to_string());
    }

    let base_dir = match from_path.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    };

    // Rust `::` module paths: handle `crate::`, `self::`, `super::`, and cross-crate workspace imports
    // (e.g. `orchard_core::store::Store` -> `orchard-core/src/store.rs` or `crates/orchard-core/src/store.rs`).
    if clean.contains("::") && !clean.contains('/') {
        let raw_segs: Vec<&str> = clean
            .split("::")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && !s.starts_with('{') && *s != "*")
            .collect();
        if !raw_segs.is_empty() {
            // Find the current crate's `src` prefix (e.g., `orchard-core/src` or `crates/orchard-core/src`)
            let crate_src_root: Option<&str> = from_path
                .find("/src/")
                .map(|i| &from_path[..i + 4])
                .or_else(|| if from_path.starts_with("src/") { Some("src") } else { None });
            let mut rust_candidates: Vec<String> = Vec::new();
            let push_mod_paths = |cands: &mut Vec<String>, prefix: &str, segs: &[&str]| {
                for take in [segs.len(), segs.len().saturating_sub(1)] {
                    if take == 0 {
                        continue;
                    }
                    let tail = segs[..take].join("/");
                    let base = if prefix.is_empty() {
                        tail
                    } else {
                        format!("{prefix}/{tail}")
                    };
                    cands.push(format!("{base}.rs"));
                    cands.push(format!("{base}/mod.rs"));
                }
            };
            match raw_segs[0] {
                "crate" => {
                    if let Some(root) = crate_src_root {
                        push_mod_paths(&mut rust_candidates, root, &raw_segs[1..]);
                    }
                }
                "self" => {
                    push_mod_paths(&mut rust_candidates, base_dir, &raw_segs[1..]);
                }
                "super" => {
                    let parent = base_dir.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
                    push_mod_paths(&mut rust_candidates, parent, &raw_segs[1..]);
                }
                crate_ident => {
                    let hyphen = crate_ident.replace('_', "-");
                    let rest = &raw_segs[1..];
                    for cname in [crate_ident, hyphen.as_str()] {
                        if rest.is_empty() {
                            rust_candidates.push(format!("{cname}/src/lib.rs"));
                            rust_candidates.push(format!("crates/{cname}/src/lib.rs"));
                        } else {
                            push_mod_paths(&mut rust_candidates, &format!("{cname}/src"), rest);
                            push_mod_paths(&mut rust_candidates, &format!("crates/{cname}/src"), rest);
                        }
                    }
                    // `use orchard_core::Store`: a name that the root of the crate hands out.
                    if rest.len() == 1 {
                        rust_candidates.extend([crate_ident, hyphen.as_str()].iter().flat_map(|c| [format!("{c}/src/lib.rs"), format!("crates/{c}/src/lib.rs")]));
                    }
                }
            }
            for cand in rust_candidates {
                if all_files.contains(cand.as_str()) {
                    return Some(cand);
                }
            }
        }
    }

    let joined = if clean.starts_with("./") || clean.starts_with("../") {
        normalize_rel_path(base_dir, clean)
    } else if (clean.contains('.') || clean.contains("::")) && !clean.contains('/') {
        // Python / Rust / Java dotted or double-colon module path
        clean.replace("::", "/").replace('.', "/")
    } else {
        clean.trim_start_matches('/').to_string()
    };

    let exts = [
        "",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".mts",
        ".cts",
        ".py",
        ".rs",
        ".go",
        ".java",
        ".cs",
        ".rb",
        "/index.js",
        "/index.mjs",
        "/index.ts",
        "/index.tsx",
        "/mod.rs",
        "/__init__.py",
    ];

    for ext in exts {
        let cand = format!("{joined}{ext}");
        if all_files.contains(cand.as_str()) {
            return Some(cand);
        }
    }

    // TypeScript names the file that will be built: `./x.js` stands for the source `x.ts`.
    if [".ts", ".tsx", ".mts", ".cts"].iter().any(|e| from_path.ends_with(e)) {
        let sources: &[(&str, &[&str])] =
            &[(".js", &[".ts", ".tsx"]), (".jsx", &[".tsx"]), (".mjs", &[".mts"]), (".cjs", &[".cts"])];
        for (built, source) in sources {
            if let Some(stem) = joined.strip_suffix(built) {
                if let Some(cand) = source.iter().map(|s| format!("{stem}{s}")).find(|c| all_files.contains(c)) {
                    return Some(cand);
                }
            }
        }
    }

    // Fallback: the one file whose path ends in the module path. Two such files: not guessed.
    // A Java import names a type, and a type stands in a .java file.
    let exts: &[&str] = if from_path.ends_with(".java") {
        &[".java"]
    } else {
        &["", ".js", ".mjs", ".ts", ".py", ".rs", ".go"]
    };
    let mut found: Option<&str> = None;
    for ext in exts {
        for path in all_files.ending_in(&format!("{joined}{ext}")) {
            if found.is_some_and(|f| f != path) {
                return None;
            }
            found = Some(path);
        }
    }
    found.map(ToString::to_string)
}

fn normalize_rel_path(base_dir: &str, rel: &str) -> String {
    let mut stack: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').filter(|s| !s.is_empty()).collect()
    };
    for part in rel.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    stack.join("/")
}

/// Is `on.name()` a call into JavaScript itself, as `list.push(1)` and `JSON.parse(text)` are?
fn is_built_in(on: &str, name: &str) -> bool {
    const OBJECTS: &[&str] = &[
        "Array", "Atomics", "BigInt", "Boolean", "Buffer", "Date", "Error", "Intl", "JSON", "Math", "Number", "Object",
        "Promise", "Reflect", "String", "Symbol", "URL", "console", "document", "globalThis", "process", "window",
    ];
    const METHODS: &[&str] = &[
        "add", "apply", "at", "bind", "call", "catch", "charAt", "charCodeAt", "clear", "codePointAt", "concat", "delete",
        "endsWith", "entries", "every", "exec", "fill", "filter", "finally", "find", "findIndex", "findLast", "flat",
        "flatMap", "forEach", "get", "has", "includes", "indexOf", "join", "keys", "lastIndexOf", "map", "match",
        "matchAll", "next", "normalize", "padEnd", "padStart", "pop", "push", "reduce", "reduceRight", "repeat", "replace",
        "replaceAll", "reverse", "search", "set", "shift", "slice", "some", "sort", "splice", "split", "startsWith",
        "subarray", "substring", "test", "then", "toFixed", "toISOString", "toLowerCase", "toSorted", "toString",
        "toUpperCase", "trim", "trimEnd", "trimStart", "unshift", "valueOf", "values",
    ];
    OBJECTS.contains(&on) || METHODS.contains(&name)
}

/// What a JavaScript or TypeScript file hands on from another file: the name it shows (None for
/// `export *`), the file, and the name there.
type HandedOn<'a> = HashMap<&'a str, Vec<(Option<&'a str>, String, &'a str)>>;

/// The piece that an import of `name` from `file` means. A name that the file only hands on is
/// followed to the file that has it.
fn imported_piece<'a>(
    file: &str,
    name: &str,
    by_place: &HashMap<(&str, &str), &'a Node>,
    by_file: &HashMap<&str, Vec<&'a Node>>,
    handed: &HandedOn,
    seen: &mut HashSet<(String, String)>,
) -> Option<&'a Node> {
    if name.is_empty() || name == "*" || !seen.insert((file.to_string(), name.to_string())) {
        return None;
    }
    if let Some(n) = by_place.get(&(file, name)) {
        return Some(n);
    }
    if name == "default" {
        let own = by_file.get(file).and_then(|l| l.iter().find(|n| n.sig.starts_with("export default ")));
        if own.is_some() {
            return own.copied();
        }
    }
    let on = handed.get(file)?;
    // A name of its own goes before `export *`, which never hands on the default.
    let named = on.iter().filter(|(shown, _, _)| *shown == Some(name)).map(|(_, f, orig)| (f, *orig));
    let all = on.iter().filter(|(shown, _, _)| shown.is_none() && name != "default").map(|(_, f, _)| (f, name));
    named.chain(all).find_map(|(f, orig)| imported_piece(f, orig, by_place, by_file, handed, seen))
}

/// Resolve all links across all files in the graph snapshot.
pub fn resolve_all_links(
    nodes: &BTreeMap<String, Node>,
    readings: &BTreeMap<String, Reading>,
) -> Vec<Link> {
    let mut links: Vec<Link> = Vec::new();
    let mut dedup: HashSet<(String, String, String)> = HashSet::new();

    let mut push_link = |kind: &str,
                         from: String,
                         to: String,
                         how: &str,
                         score: i32,
                         rule: &str,
                         path: &str,
                         line: usize| {
        if from == to {
            return;
        }
        let key = (kind.to_string(), from.clone(), to.clone());
        if dedup.insert(key) {
            links.push(Link {
                kind: kind.to_string(),
                from,
                to,
                how: how.to_string(),
                score,
                rule: rule.to_string(),
                line: if line > 0 { Some(line) } else { None },
                evidence: if line > 0 {
                    vec![Evidence {
                        path: path.to_string(),
                        line,
                    }]
                } else {
                    Vec::new()
                },
            });
        }
    };

    // Build lookup indexes
    let mut by_place: HashMap<(&str, &str), &Node> = HashMap::new();
    let mut by_file: HashMap<&str, Vec<&Node>> = HashMap::new();
    let mut by_name: HashMap<&str, Vec<&Node>> = HashMap::new();
    let all_files: FileIndex = nodes.values().map(|n| n.path.as_str()).collect();

    for n in nodes.values() {
        by_place.insert((n.path.as_str(), n.qual.as_str()), n);
        by_file.entry(n.path.as_str()).or_default().push(n);
        if n.kind != "file" {
            by_name.entry(n.name.as_str()).or_default().push(n);
        }
    }

    // 1. Contains links (file -> top-level pieces, class -> methods)
    for (path, reading) in readings {
        let Some(file_node) = by_place.get(&(path.as_str(), "")).copied() else {
            continue;
        };
        for p in &reading.pieces {
            if p.kind == "file" {
                continue;
            }
            let Some(child) = by_place.get(&(path.as_str(), p.qual.as_str())).copied() else {
                continue;
            };
            let parent_node = p
                .parent
                .as_deref()
                .and_then(|pq| by_place.get(&(path.as_str(), pq)).copied())
                .unwrap_or(file_node);
            push_link(
                "contains",
                parent_node.id.clone(),
                child.id.clone(),
                "extracted",
                100,
                "contains",
                path,
                p.line,
            );
        }
    }

    // Channel collectors for cross-file HTTP routes, SQL tables, events, and env keys
    let mut http_calls: Vec<(String, String, String, usize)> = Vec::new(); // (from_id, url, path, line)
    let mut routes: Vec<(String, String, String, String, usize)> = Vec::new(); // (from_id, route, handler, path, line)
    let mut event_emits: Vec<(String, String, String, usize)> = Vec::new();
    let mut event_ons: Vec<(String, String, String, usize)> = Vec::new();
    let mut key_reads: Vec<(String, String, String, usize)> = Vec::new();
    let mut key_writes: Vec<(String, String, String, usize)> = Vec::new();

    // 2. Per-file imports, calls, extends, note code refs. Java, C#, Go and Ruby have their own
    // rules for the first three (packages.rs).
    let packages = Packages::new(readings.iter().map(|(p, r)| (p.as_str(), r)), all_files.all.iter().copied());
    let mut handed: HandedOn = HashMap::new();
    for (path, reading) in readings {
        for r in reading.refs.iter().filter(|r| r.kind == "import" && r.re) {
            if let Some(file) = r.module.as_deref().and_then(|m| resolve_module_path(path, m, &all_files)) {
                let shown = r.as_name.as_deref().or((r.name != "*").then_some(r.name.as_str()));
                handed.entry(path.as_str()).or_default().push((shown, file, r.name.as_str()));
            }
        }
    }
    let piece_of = |file: &str, name: &str| imported_piece(file, name, &by_place, &by_file, &handed, &mut HashSet::new());
    for (path, reading) in readings {
        let Some(file_node) = by_place.get(&(path.as_str(), "")).copied() else {
            continue;
        };

        let packaged = is_packaged(reading.language.as_deref());
        let script = matches!(reading.language.as_deref(), Some("javascript" | "typescript"));
        for f in packages.links_of(path, reading) {
            let from = by_place.get(&(path.as_str(), f.from)).copied().unwrap_or(file_node);
            if let Some(to) = by_place.get(&(f.path, f.qual)).copied() {
                push_link(f.kind, from.id.clone(), to.id.clone(), "extracted", 100, f.rule, path, f.line);
            }
        }

        // Track imported files and imported symbols for this file
        let mut imported_files: Vec<String> = Vec::new();
        let mut imported_symbols: HashMap<String, (String, String)> = HashMap::new(); // local_name -> (target_file, orig_name)

        for r in &reading.refs {
            if r.kind == "import" && !packaged {
                if let Some(module) = &r.module {
                    if let Some(target_file) = resolve_module_path(path, module, &all_files) {
                        if let Some(target_node) =
                            by_place.get(&(target_file.as_str(), "")).copied()
                        {
                            push_link(
                                "imports",
                                file_node.id.clone(),
                                target_node.id.clone(),
                                "extracted",
                                100,
                                "import-file",
                                path,
                                r.line,
                            );
                        }
                        if !imported_files.contains(&target_file) {
                            imported_files.push(target_file.clone());
                        }
                        // A name that is only handed on is not known in this file.
                        if !r.name.is_empty() && !r.re {
                            let local = r.as_name.as_deref().unwrap_or(&r.name).to_string();
                            imported_symbols.insert(local, (target_file, r.name.clone()));
                        }
                    }
                }
            }
        }

        // Resolve calls, extends, routes, events, markdown code refs
        for r in &reading.refs {
            let from_node = by_place
                .get(&(path.as_str(), r.from.as_str()))
                .copied()
                .unwrap_or(file_node);

            match r.kind.as_str() {
                "call" | "extends" if packaged => {}
                "call" => {
                    // Priority 1: explicitly imported symbol, or `shop.close()` after
                    // `import * as shop`
                    let space = r.on.as_ref().and_then(|on| imported_symbols.get(on)).filter(|(_, orig)| orig == "*");
                    let bare = !script || r.on.is_none();
                    let named = imported_symbols.get(&r.name).filter(|_| bare).map(|(tf, orig)| (tf, orig));
                    let wanted = space.map(|(tf, _)| (tf, &r.name)).or(named);
                    if let Some((tf, orig)) = wanted {
                        if let Some(target) = piece_of(tf, orig) {
                            push_link(
                                "calls",
                                from_node.id.clone(),
                                target.id.clone(),
                                "extracted",
                                100,
                                "call-imported",
                                path,
                                r.line,
                            );
                            continue;
                        }
                    }
                    // Priority 2: same-file piece
                    if let Some(same) = by_file.get(path.as_str()).and_then(|list| {
                        list.iter()
                            .find(|n| n.kind != "file" && (n.name == r.name || n.qual == r.name))
                            .copied()
                    }) {
                        push_link(
                            "calls",
                            from_node.id.clone(),
                            same.id.clone(),
                            "extracted",
                            100,
                            "call-same-file",
                            path,
                            r.line,
                        );
                        continue;
                    }
                    // Priority 3: exported symbol in any imported file. In JavaScript and TypeScript a
                    // bare name must be imported, and for `x.name()` nothing says what `x` is.
                    if script && (bare || is_built_in(r.on.as_deref().unwrap_or(""), &r.name)) {
                        continue;
                    }
                    let mut matched_imp = None;
                    for tf in &imported_files {
                        if let Some(found) = by_file.get(tf.as_str()).and_then(|list| {
                            list.iter()
                                .find(|n| {
                                    n.kind != "file" && (n.name == r.name || n.qual == r.name)
                                })
                                .copied()
                        }) {
                            matched_imp = Some(found);
                            break;
                        }
                    }
                    if let Some(target) = matched_imp {
                        push_link(
                            "calls",
                            from_node.id.clone(),
                            target.id.clone(),
                            "extracted",
                            if script { 60 } else { 100 },
                            "call-imported-file",
                            path,
                            r.line,
                        );
                    }
                }
                "extends" => {
                    if let Some((tf, orig)) = imported_symbols.get(&r.name) {
                        if let Some(target) = piece_of(tf, orig) {
                            push_link(
                                "extends",
                                from_node.id.clone(),
                                target.id.clone(),
                                "extracted",
                                100,
                                "extends-imported",
                                path,
                                r.line,
                            );
                            continue;
                        }
                    }
                    if let Some(same) = by_file.get(path.as_str()).and_then(|list| {
                        list.iter()
                            .find(|n| n.kind == "class" && n.name == r.name)
                            .copied()
                    }) {
                        push_link(
                            "extends",
                            from_node.id.clone(),
                            same.id.clone(),
                            "extracted",
                            100,
                            "extends-same-file",
                            path,
                            r.line,
                        );
                    }
                }
                "http-call" => {
                    http_calls.push((from_node.id.clone(), r.name.clone(), path.clone(), r.line));
                }
                "route" => {
                    let handler = r.module.clone().unwrap_or_default();
                    routes.push((
                        from_node.id.clone(),
                        r.name.clone(),
                        handler.clone(),
                        path.clone(),
                        r.line,
                    ));
                    // Link route file -> handler function if found in same or imported file
                    if !handler.is_empty() {
                        if let Some(hnode) = by_file.get(path.as_str()).and_then(|list| {
                            list.iter()
                                .find(|n| n.name == handler || n.qual == handler)
                                .copied()
                        }) {
                            push_link(
                                "handles",
                                from_node.id.clone(),
                                hnode.id.clone(),
                                "channel",
                                90,
                                "route-handler",
                                path,
                                r.line,
                            );
                        } else if let Some((tf, orig)) = imported_symbols.get(&handler) {
                            if let Some(hnode) =
                                by_place.get(&(tf.as_str(), orig.as_str())).copied()
                            {
                                push_link(
                                    "handles",
                                    from_node.id.clone(),
                                    hnode.id.clone(),
                                    "channel",
                                    90,
                                    "route-handler",
                                    path,
                                    r.line,
                                );
                            }
                        }
                    }
                }
                "event-emit" => {
                    event_emits.push((from_node.id.clone(), r.name.clone(), path.clone(), r.line));
                }
                "event-on" => {
                    event_ons.push((from_node.id.clone(), r.name.clone(), path.clone(), r.line));
                }
                "key-read" => {
                    key_reads.push((from_node.id.clone(), r.name.clone(), path.clone(), r.line));
                }
                "key-write" => {
                    key_writes.push((from_node.id.clone(), r.name.clone(), path.clone(), r.line));
                }
                "ref" if r.module.as_deref() == Some("code") => {
                    // Markdown note naming a code piece
                    if let Some((p, q)) = r.name.split_once("::") {
                        if let Some(target) = by_place.get(&(p, q)).copied() {
                            push_link(
                                "names",
                                file_node.id.clone(),
                                target.id.clone(),
                                "extracted",
                                100,
                                "note-names-place",
                                path,
                                r.line,
                            );
                        }
                    } else if let Some(cands) = by_name.get(r.name.as_str()) {
                        if cands.len() == 1 {
                            push_link(
                                "names",
                                file_node.id.clone(),
                                cands[0].id.clone(),
                                "extracted",
                                100,
                                "note-names-unique",
                                path,
                                r.line,
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // 3. Cross-file channel links: HTTP calls -> routes, events -> listeners, key writers -> readers
    for (caller_id, url, path, line) in &http_calls {
        for (route_node_id, route_sig, _, _, _) in &routes {
            let route_path = route_sig
                .split_once(' ')
                .map(|(_, p)| p)
                .unwrap_or(route_sig);
            if url == route_path || url.ends_with(route_path) {
                push_link(
                    "requests",
                    caller_id.clone(),
                    route_node_id.clone(),
                    "channel",
                    85,
                    "http-route",
                    path,
                    *line,
                );
            }
        }
    }

    for (emit_id, ev_name, path, line) in &event_emits {
        for (on_id, on_name, _, _) in &event_ons {
            if ev_name == on_name {
                push_link(
                    "emits",
                    emit_id.clone(),
                    on_id.clone(),
                    "channel",
                    80,
                    "event-channel",
                    path,
                    *line,
                );
            }
        }
    }

    for (w_id, wk, path, line) in &key_writes {
        for (r_id, rk, _, _) in &key_reads {
            if wk == rk {
                push_link(
                    "writes-key",
                    w_id.clone(),
                    r_id.clone(),
                    "channel",
                    75,
                    "key-channel",
                    path,
                    *line,
                );
            }
        }
    }

    // SQL -> its table, a key -> what it points at, a business definition -> what it defines.
    // The rules and scores are those of src/graph/channels.mjs of the JavaScript version.
    let mut tables: HashMap<String, Vec<(&str, &Node)>> = HashMap::new();
    for (path, reading) in readings {
        for r in reading.refs.iter().filter(|r| r.kind == "table") {
            if let Some(n) = by_place.get(&(path.as_str(), r.from.as_str())).copied() {
                tables.entry(r.name.to_lowercase()).or_default().push((path.as_str(), n));
            }
        }
    }
    let mut columns: HashMap<(&str, String), &Node> = HashMap::new();
    if !tables.is_empty() {
        for n in nodes.values().filter(|n| n.kind == "column") {
            columns.insert((n.path.as_str(), n.qual.to_lowercase()), n);
        }
    }
    for (path, reading) in readings {
        for r in &reading.refs {
            let (kind, rule, score) = match r.kind.as_str() {
                "sql" => ("queries", "sql-table-match", 85),
                "key-to" => ("references", "sql-foreign-key", 95),
                "key-name" => ("references", "sql-key-name", 60),
                "defines" => ("defines", "business-def", 90),
                _ => continue,
            };
            let Some(from) = by_place
                .get(&(path.as_str(), r.from.as_str()))
                .or_else(|| by_place.get(&(path.as_str(), "")))
                .copied()
            else {
                continue;
            };
            let wanted: Vec<&str> = match r.kind.as_str() {
                "key-name" => std::iter::once("id").chain(r.on.as_deref()).collect(),
                _ => r.as_name.as_deref().into_iter().collect(),
            };
            for (tpath, table) in tables.get(&r.name.to_lowercase()).into_iter().flatten() {
                let to = wanted
                    .iter()
                    .find_map(|c| columns.get(&(*tpath, format!("{}.{c}", table.qual).to_lowercase())).copied())
                    .unwrap_or(table);
                push_link(kind, from.id.clone(), to.id.clone(), "inferred", score, rule, path, r.line);
            }
        }
    }

    links.sort_by(|a, b| {
        a.from
            .cmp(&b.from)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.to.cmp(&b.to))
    });
    links
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_rust_intra_and_cross_crate_workspace_imports() {
        let files: FileIndex = [
            "orchard-core/src/store.rs",
            "orchard-core/src/errors.rs",
            "orchard-core/src/lib.rs",
            "orchard-vcs/src/work.rs",
            "orchard-vcs/src/verify.rs",
            "orchard-net/src/server.rs",
            "orchard-net/src/util.rs",
        ]
        .into_iter()
        .collect();

        // Cross-crate hyphenated workspace import (`orchard_core` -> `orchard-core/src/store.rs`)
        assert_eq!(
            resolve_module_path("orchard-vcs/src/work.rs", "orchard_core::store::Store", &files),
            Some("orchard-core/src/store.rs".to_string())
        );
        // Intra-crate `crate::` import
        assert_eq!(
            resolve_module_path("orchard-net/src/server.rs", "crate::util::list_all_refs", &files),
            Some("orchard-net/src/util.rs".to_string())
        );
        // `self::` import
        assert_eq!(
            resolve_module_path("orchard-vcs/src/work.rs", "self::verify::verify_store", &files),
            Some("orchard-vcs/src/verify.rs".to_string())
        );
        // Crate root fallback (`orchard_core::*`)
        assert_eq!(
            resolve_module_path("orchard-vcs/src/work.rs", "orchard_core::*", &files),
            Some("orchard-core/src/lib.rs".to_string())
        );
    }

    #[test]
    fn resolves_crates_prefixed_workspace_paths() {
        let files: FileIndex = [
            "crates/orchard-core/src/store.rs",
            "crates/orchard-net/src/server.rs",
        ]
        .into_iter()
        .collect();
        assert_eq!(
            resolve_module_path(
                "crates/orchard-net/src/server.rs",
                "orchard_core::store::StoreWriteLock",
                &files
            ),
            Some("crates/orchard-core/src/store.rs".to_string())
        );
    }

    #[test]
    fn finds_a_java_type_by_the_end_of_its_path() {
        let files: FileIndex = [
            "Ghidra/Framework/Model/src/main/java/ghidra/program/model/listing/Program.java",
            "Ghidra/Framework/Model/src/main/java/other/NotProgram.java",
            "A/src/main/java/app/Twice.java",
            "B/src/main/java/app/Twice.java",
            "tools/app/helper.py",
        ]
        .into_iter()
        .collect();
        let from = "Ghidra/Features/Base/src/main/java/ghidra/app/Tool.java";
        assert_eq!(
            resolve_module_path(from, "ghidra.program.model.listing.Program", &files).as_deref(),
            Some("Ghidra/Framework/Model/src/main/java/ghidra/program/model/listing/Program.java")
        );
        // Outside the project; only the end of a name; two files fit; a file of another language.
        for module in ["java.util.List", "other.Program", "app.Twice", "app.helper"] {
            assert_eq!(resolve_module_path(from, module, &files), None, "{module}");
        }
        // Other languages keep their fallback.
        assert_eq!(resolve_module_path("tools/run.py", "app.helper", &files).as_deref(), Some("tools/app/helper.py"));
    }

    #[test]
    fn many_unknown_imports_do_not_walk_over_all_files() {
        let paths: Vec<String> = (0..20_000).map(|i| format!("m{}/src/main/java/a/p{}/T{i}.java", i % 90, i % 700)).collect();
        let files: FileIndex = paths.iter().map(String::as_str).collect();
        let start = std::time::Instant::now();
        for i in 0..100_000 {
            assert_eq!(resolve_module_path(&paths[0], &format!("java.util.U{i}"), &files), None);
        }
        // Far under a second in practice; a walk over all files takes many minutes.
        assert!(start.elapsed().as_secs() < 30, "{:?}", start.elapsed());
    }
}
