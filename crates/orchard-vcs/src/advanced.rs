use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use orchard_core::content;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::ledger::{now_ms, read_all_rows};
use orchard_core::refs::{decode_move, decode_ref, encode_ref, RefValue};
use orchard_core::store::{Store, StoreWriteLock};
use orchard_governance::gate::ReadGate;
use serde::{Deserialize, Serialize};

use crate::verify::verify_store;
use crate::work::history_of;


#[derive(Debug, Clone, Serialize)]
pub struct BlameLine {
    pub line_no: usize,
    pub change: String,
    pub author: String,
    pub time: i64,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShelfEntry {
    pub name: String,
    pub files: usize,
    pub saved_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BisectState {
    pub line: String,
    pub commits: Vec<String>,
    pub low: usize,
    pub high: usize,
    pub current: usize,
    pub done: bool,
    pub culprit: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RepairPlan {
    pub ok: bool,
    pub problems: Vec<String>,
    pub actions: Vec<String>,
}

/// Attributes each line of `rel_path` at the head of `line` to the earliest change in history
/// that introduced that line's text.
pub fn blame_file(store: &Store, line: &str, rel_path: &str) -> Result<Vec<BlameLine>> {
    blame_for(store, line, rel_path, &ReadGate::open())
}

/// Refused for a file that the reader may not read, whether or not the line holds it.
pub fn blame_for(store: &Store, line: &str, rel_path: &str, gate: &ReadGate) -> Result<Vec<BlameLine>> {
    let norm = rel_path.replace('\\', "/");
    if !gate.may(&norm) {
        return fail(ErrorCode::NotAllowed, format!("this key may not read \"{norm}\""));
    }
    let hist = history_of(store, line, 500)?;
    if hist.is_empty() {
        return fail(ErrorCode::Unknown, format!("no history on line \"{line}\""));
    }

    // Load current head text of the file
    let head = &hist[0];
    // The file at every version, from the oldest one on: what stood there, and then each change.
    let mut at = store.files_at(hist.last().map(|h| h.change.as_str()))?.remove(&norm).map(|f| f.hash);
    let mut versions = vec![at.clone()];
    for h in hist.iter().rev().skip(1) {
        if let Some(e) = store.change(&h.change)?.and_then(|c| c.entries.into_iter().find(|e| e.path == norm)) {
            at = e.hash;
        }
        versions.push(at.clone());
    }
    versions.reverse();
    let head_entry = versions[0]
        .as_deref()
        .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("file \"{norm}\" not found on \"{line}\"")))?;
    let head_bytes = content::get_bytes(&store.files, head_entry)?.unwrap_or_default();
    let head_text = String::from_utf8_lossy(&head_bytes);
    let head_lines: Vec<String> = head_text.lines().map(|l| l.to_string()).collect();

    // Default attribution is head; walk older commits to push attribution back while line matches
    let mut blamed: Vec<BlameLine> = head_lines
        .iter()
        .enumerate()
        .map(|(i, text)| BlameLine {
            line_no: i + 1,
            change: head.change.clone(),
            author: head.author.clone(),
            time: head.time,
            text: text.clone(),
        })
        .collect();

    for (h, version) in hist.iter().zip(&versions).skip(1) {
        let Some(id) = version else { continue };
        let bytes = content::get_bytes(&store.files, id)?.unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        let prev_set: std::collections::HashSet<&str> = text.lines().collect();
        for bl in &mut blamed {
            if prev_set.contains(bl.text.as_str()) {
                bl.change = h.change.clone();
                bl.author = h.author.clone();
                bl.time = h.time;
            }
        }
    }

    Ok(blamed)
}

const SHELVES: &str = ".orchard-shelves";
const BISECT: &str = ".orchard-bisect.json";

/// Whether a file or folder of this name belongs to `shelf` or `bisect`, and not to the
/// project. They stand in the folder that the command was run in, so at any depth.
pub fn is_helper_name(name: &str) -> bool {
    name == SHELVES || name == BISECT
}

/// The same for a path of the project.
pub fn is_helper_path(path: &str) -> bool {
    path.split('/').any(is_helper_name)
}

fn shelves_root(folder: &Path) -> PathBuf {
    folder.join(SHELVES)
}

fn copy_dir_filtered(src: &Path, dst: &Path) -> Result<usize> {
    fs::create_dir_all(dst)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("mkdir {}: {e}", dst.display())))?;
    let mut count = 0usize;
    let rd = fs::read_dir(src)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("read_dir {}: {e}", src.display())))?;
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == ".orchard" || name == ".git" || is_helper_name(&name) {
            continue;
        }
        let sp = entry.path();
        let dp = dst.join(&name);
        if sp.is_dir() {
            count += copy_dir_filtered(&sp, &dp)?;
        } else if sp.is_file() {
            fs::copy(&sp, &dp)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("copy {}: {e}", sp.display())))?;
            count += 1;
        }
    }
    Ok(count)
}

pub fn shelf_save(folder: &Path, name: &str) -> Result<ShelfEntry> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return fail(ErrorCode::Usage, "invalid shelf name");
    }
    let dest = shelves_root(folder).join(name);
    if dest.exists() {
        return fail(ErrorCode::Exists, format!("shelf \"{name}\" already exists"));
    }
    let files = copy_dir_filtered(folder, &dest)?;
    Ok(ShelfEntry {
        name: name.to_string(),
        files,
        saved_at: now_ms(),
    })
}

pub fn shelf_list(folder: &Path) -> Result<Vec<ShelfEntry>> {
    let root = shelves_root(folder);
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let rd = fs::read_dir(&root)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("read_dir: {e}")))?;
    for entry in rd.flatten() {
        if entry.path().is_dir() {
            let name = entry.file_name().to_string_lossy().to_string();
            out.push(ShelfEntry {
                name,
                files: 0,
                saved_at: 0,
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn shelf_apply(folder: &Path, name: &str) -> Result<usize> {
    let src = shelves_root(folder).join(name);
    if !src.is_dir() {
        return fail(ErrorCode::Unknown, format!("unknown shelf \"{name}\""));
    }
    copy_dir_filtered(&src, folder)
}

pub fn shelf_drop(folder: &Path, name: &str) -> Result<()> {
    let src = shelves_root(folder).join(name);
    if !src.is_dir() {
        return fail(ErrorCode::Unknown, format!("unknown shelf \"{name}\""));
    }
    fs::remove_dir_all(&src)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("remove shelf: {e}")))?;
    Ok(())
}

fn bisect_file(folder: &Path) -> PathBuf {
    folder.join(BISECT)
}

pub fn bisect_start(
    store: &Store,
    folder: &Path,
    line: &str,
    good: &str,
    bad: &str,
) -> Result<BisectState> {
    let hist = history_of(store, line, 1000)?;
    // hist is newest-first; reverse to oldest-first
    let mut ordered: Vec<String> = hist.into_iter().map(|h| h.change).collect();
    ordered.reverse();
    let g_idx = ordered
        .iter()
        .position(|c| c == good || c.starts_with(good))
        .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("good change \"{good}\" not found")))?;
    let b_idx = ordered
        .iter()
        .position(|c| c == bad || c.starts_with(bad))
        .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("bad change \"{bad}\" not found")))?;
    if g_idx >= b_idx {
        return fail(ErrorCode::Usage, "good change must precede bad change in history");
    }
    let slice = ordered[g_idx..=b_idx].to_vec();
    let high = slice.len() - 1;
    let current = high / 2;
    let done = high <= 1;
    let culprit = if done { Some(slice[high].clone()) } else { None };
    let st = BisectState {
        line: line.to_string(),
        commits: slice,
        low: 0,
        high,
        current,
        done,
        culprit,
    };
    let raw = serde_json::to_string_pretty(&st)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    fs::write(bisect_file(folder), raw)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    Ok(st)
}

pub fn bisect_step(folder: &Path, is_good: bool) -> Result<BisectState> {
    let p = bisect_file(folder);
    if !p.exists() {
        return fail(ErrorCode::Unknown, "no active bisect session (run `orchard bisect start`)");
    }
    let raw = fs::read_to_string(&p)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let mut st: BisectState = serde_json::from_str(&raw)
        .map_err(|e| OrchardError::new(ErrorCode::Damaged, e.to_string()))?;
    if !st.done {
        if is_good {
            st.low = st.current;
        } else {
            st.high = st.current;
        }
        if st.high <= st.low + 1 {
            st.done = true;
            st.current = st.high;
            st.culprit = st.commits.get(st.high).cloned();
        } else {
            st.current = (st.low + st.high) / 2;
        }
        let out = serde_json::to_string_pretty(&st)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        fs::write(&p, out)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    }
    Ok(st)
}

pub fn bisect_status(folder: &Path) -> Result<Option<BisectState>> {
    let p = bisect_file(folder);
    if !p.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&p)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let st: BisectState = serde_json::from_str(&raw)
        .map_err(|e| OrchardError::new(ErrorCode::Damaged, e.to_string()))?;
    Ok(Some(st))
}

pub fn bisect_reset(folder: &Path) -> Result<bool> {
    let p = bisect_file(folder);
    if p.exists() {
        fs::remove_file(&p)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        return Ok(true);
    }
    Ok(false)
}

/// Where each line stands by the log of its moves. The map `refs` only repeats it.
pub fn lines_by_log(store: &Store) -> Result<BTreeMap<String, RefValue>> {
    let mut out: BTreeMap<String, RefValue> = BTreeMap::new();
    for row in read_all_rows(store, "moves")? {
        let m = decode_move(&row.body)?;
        let moves = out.get(&m.ref_name).map_or(0, |r| r.moves) + 1;
        out.insert(m.ref_name, RefValue { target: m.to, moves });
    }
    Ok(out)
}

/// The lines whose place in `refs` is not the one their log says.
pub fn lines_off(store: &Store) -> Result<Vec<String>> {
    let want = lines_by_log(store)?;
    let mut have = BTreeMap::new();
    for row in store.records.keys("refs", "", None)? {
        have.insert(row.key, decode_ref(&row.value).ok());
    }
    let mut off: Vec<String> = want.iter().filter(|(n, r)| have.get(*n) != Some(&Some((*r).clone()))).map(|(n, _)| n.clone()).collect();
    off.extend(have.into_keys().filter(|n| !want.contains_key(n)));
    Ok(off)
}

/// Sets every line back to the place its own log says. It writes no record and takes none
/// away. An early build could leave a line in the wrong place after a fetch or a push.
pub fn repair_lines(store: &Store) -> Result<Vec<String>> {
    let _lock = StoreWriteLock::acquire(&store.dir)?;
    let off = lines_off(store)?;
    let want = lines_by_log(store)?;
    store.records.transaction(|tx| {
        for name in &off {
            match want.get(name) {
                Some(r) => drop(tx.set("refs", name, &encode_ref(r.target.as_deref(), r.moves)?, None)?),
                None => drop(tx.del("refs", name, None)?),
            }
        }
        Ok(())
    })?;
    store.records.settle()?;
    Ok(off)
}

pub fn repair_plan(store: &Store) -> Result<RepairPlan> {
    let ver = verify_store(store, true)?;
    let mut actions = Vec::new();
    if ver.ok {
        actions.push("Store verified clean; no repair actions required.".to_string());
    } else {
        for p in &ver.problems {
            if p.starts_with("the ref ") || p.starts_with("the log moves the line ") {
                actions.push(format!("Set the lines back to what their log says (`orchard repair lines`): {p}"));
            } else if p.contains("tree") || p.contains("derived") {
                actions.push(format!("Rebuild derived index (`orchard graph rebuild`) for: {p}"));
            } else if p.contains("hash") || p.contains("missing") {
                actions.push(format!("Restore missing/damaged object from backup (`orchard restore`) or peer (`orchard sync`): {p}"));
            } else {
                actions.push(format!("Inspect and restore from verified backup: {p}"));
            }
        }
    }
    Ok(RepairPlan {
        ok: ver.ok,
        problems: ver.problems,
        actions,
    })
}
