use orchard_core::change::{ChangeEntry, FileMode};
use orchard_core::content::{content_id_of, get_bytes, put_bytes};
use orchard_core::enc::{decode, encode, Value};
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::hash::{id_from_bytes, id_of, id_to_bytes, Domain};
use orchard_core::keys::KeySigner;
use orchard_core::paths::by_bytes;
use orchard_core::refs::{check_ref_name, decode_ref};
use orchard_core::registry::load_checked_register;
use orchard_core::rulebook::{load_checked_rules, rule_num, rule_on};
use orchard_core::secrets::{scan_and_mask_for, Accepted};
use orchard_core::store::{Store, StoreWriteLock};
use orchard_governance::gate::{read_gate, ReadGate};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::advanced::{is_helper_name, is_helper_path};
use crate::door::{head_of, note_staged, propose_in, Answer};
use crate::checks::{path_problem, unsafe_here};
use crate::ignore::{self, Follow};
use crate::offer::put_reason;
use crate::proposals::{Offer, Packet};
use crate::rebase::first_parents;

const FOLDER_STATE_LAYOUT: i64 = 7;

#[derive(Debug, Clone)]
pub struct FolderFileStamp {
    pub size: i64,
    pub mtime: String,
    pub ctime: String,
    pub ino: String,
    pub mode: i64,
    pub hash: String,
    pub seen: String,
    pub as_file: bool,
    pub landed: bool,
    pub masked: bool,
}

impl FolderFileStamp {
    // For a file that is only looked at.
    fn nothing() -> Self {
        Self { size: 0, mtime: String::new(), ctime: String::new(), ino: String::new(), mode: 0, hash: String::new(), seen: String::new(), as_file: false, landed: false, masked: false }
    }
}

#[derive(Debug, Clone)]
pub struct FolderState {
    pub line: Option<String>,
    pub base: Option<String>,
    pub files: BTreeMap<String, FolderFileStamp>,
    /// Files of the version that are not here, because the key of the checkout may not read
    /// them. A read never takes them for deleted.
    pub absent: BTreeSet<String>,
    pub read_only: bool,
    /// The other lines this folder was read into since its last checkout, each with the last
    /// change of it that the folder held. A checkout writes other files, so it empties this.
    pub lines: BTreeMap<String, String>,
}

impl FolderState {
    pub fn empty() -> Self {
        Self {
            line: None,
            base: None,
            files: BTreeMap::new(),
            absent: BTreeSet::new(),
            read_only: false,
            lines: BTreeMap::new(),
        }
    }
}

pub fn state_file_of(folder: &Path) -> PathBuf {
    folder.join(".orchard").join("folder-state")
}

pub fn load_folder_state(folder: &Path, store_id: &str) -> FolderState {
    let file = state_file_of(folder);
    let Ok(bytes) = std::fs::read(&file) else {
        return FolderState::empty();
    };
    let Ok(v) = decode(&bytes) else {
        return FolderState::empty();
    };
    let Some(parts) = v.as_list() else {
        return FolderState::empty();
    };
    if parts.len() < 10 {
        return FolderState::empty();
    }
    let layout = parts[0].as_i64().unwrap_or(0);
    if layout != FOLDER_STATE_LAYOUT && layout != 6 {
        return FolderState::empty();
    }
    if parts[1].as_str() != Some(store_id) {
        return FolderState::empty();
    }
    let line = parts[2].as_str().map(ToString::to_string);
    let base = parts[3]
        .as_bytes()
        .and_then(|b| id_from_bytes(b, Some(Domain::Change)).ok());
    let mut files = BTreeMap::new();
    if let Some(rows) = parts[8].as_list() {
        for r in rows {
            if let Some(c) = r.as_list() {
                if c.len() >= 9 {
                    if let (Some(rel), Some(size), Some(mtime), Some(ino), Some(mode), Some(hb), Some(seen), Some(flags), Some(ctime)) = (
                        c[0].as_str(),
                        c[1].as_i64(),
                        c[2].as_str(),
                        c[3].as_str(),
                        c[4].as_i64(),
                        c[5].as_bytes(),
                        c[6].as_str(),
                        c[7].as_i64(),
                        c[8].as_str(),
                    ) {
                        if let Ok(hash) = id_from_bytes(hb, Some(Domain::Content)) {
                            files.insert(
                                rel.to_string(),
                                FolderFileStamp {
                                    size,
                                    mtime: mtime.to_string(),
                                    ctime: ctime.to_string(),
                                    ino: ino.to_string(),
                                    mode,
                                    hash,
                                    seen: seen.to_string(),
                                    as_file: (flags & 1) != 0,
                                    landed: (flags & 2) != 0,
                                    masked: (flags & 4) != 0,
                                },
                            );
                        }
                    }
                }
            }
        }
    }
    let absent = parts[7].as_list().unwrap_or(&[]).iter().filter_map(Value::as_str).map(ToString::to_string).collect();
    let read_only = parts
        .get(10)
        .and_then(Value::as_i64)
        .is_some_and(|f| (f & 1) != 0);
    // (A folder state of before has no such list.)
    let lines = parts
        .get(11)
        .and_then(Value::as_list)
        .unwrap_or(&[])
        .iter()
        .filter_map(|row| {
            let [name, change] = row.as_list()? else { return None };
            Some((name.as_str()?.to_string(), id_from_bytes(change.as_bytes()?, Some(Domain::Change)).ok()?))
        })
        .collect();
    FolderState {
        line,
        base,
        files,
        absent,
        read_only,
        lines,
    }
}

pub fn save_folder_state(folder: &Path, store_id: &str, state: &FolderState) -> Result<()> {
    let file = state_file_of(folder);
    if let Some(parent) = file.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            OrchardError::new(ErrorCode::Fault, format!("cannot create .orchard dir: {e}"))
        })?;
    }
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos())
        .to_string();
    let mut rows = Vec::with_capacity(state.files.len());
    let mut items: Vec<(&String, &FolderFileStamp)> = state.files.iter().collect();
    items.sort_by(|a, b| by_bytes(a.0, b.0));
    for (rel, e) in items {
        let flags = i64::from(e.as_file) | (i64::from(e.landed) << 1) | (i64::from(e.masked) << 2);
        rows.push(Value::List(vec![
            Value::Text(rel.clone()),
            Value::Int(e.size),
            Value::Text(e.mtime.clone()),
            Value::Text(e.ino.clone()),
            Value::Int(e.mode),
            Value::Bytes(id_to_bytes(&e.hash, Some(Domain::Content))?),
            Value::Text(e.seen.clone()),
            Value::Int(flags),
            Value::Text(e.ctime.clone()),
        ]));
    }
    let base_val = match &state.base {
        Some(b) => Value::Bytes(id_to_bytes(b, Some(Domain::Change))?),
        None => Value::Null,
    };
    let line_val = match &state.line {
        Some(l) => Value::Text(l.clone()),
        None => Value::Null,
    };
    let lines = state
        .lines
        .iter()
        .map(|(name, change)| Ok(Value::List(vec![Value::Text(name.clone()), Value::Bytes(id_to_bytes(change, Some(Domain::Change))?)])))
        .collect::<Result<Vec<_>>>()?;
    let encoded = encode(&Value::List(vec![
        Value::Int(FOLDER_STATE_LAYOUT),
        Value::Text(store_id.to_string()),
        line_val,
        base_val,
        Value::Text(String::new()),
        Value::Null,
        Value::Text(now_ns),
        Value::List(state.absent.iter().cloned().map(Value::Text).collect()),
        Value::List(rows),
        Value::Null,
        Value::Int(i64::from(state.read_only)),
        Value::List(lines),
    ]))?;
    let tmp = file.with_extension(format!("{}.tmp", std::process::id()));
    std::fs::write(&tmp, encoded)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot write folder-state: {e}")))?;
    std::fs::rename(&tmp, &file)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot rename folder-state: {e}")))?;
    Ok(())
}

type ScannedFiles = BTreeMap<String, (Vec<u8>, FileMode, FolderFileStamp)>;

/// What a walk of a working folder found.
struct Scan {
    files: ScannedFiles,
    /// What the ignore rules left out: files, and folders with a `/` at the end.
    ignored: BTreeSet<String>,
}

impl Scan {
    /// Whether the ignore rules left this file out, by itself or with its folder.
    fn leaves_out(&self, rel: &str) -> bool {
        self.ignored.contains(rel) || rel.match_indices('/').any(|(i, _)| self.ignored.contains(&rel[..=i]))
    }
}

/// The files and links to read, as (path in the project, path on disk), and what was left out.
type Walked = (Vec<(String, PathBuf)>, BTreeSet<String>);

// Walks a folder with its ignore rules. The tools' own folders, and the files of `shelf` and
// `bisect`, are left out without a word.
fn walk_folder(folder: &Path, follow: Follow) -> Result<Walked> {
    let fault = |at: &Path, e: std::io::Error| OrchardError::new(ErrorCode::Fault, format!("cannot read {}: {e}", at.display()));
    let (mut found, mut left_out) = (Vec::new(), BTreeSet::new());
    let mut open = vec![(folder.to_path_buf(), String::new(), ignore::of_root(folder, follow))];
    while let Some((full, dir, inherited)) = open.pop() {
        let rules = ignore::of_folder(&full, &dir, &inherited, follow);
        for entry in std::fs::read_dir(&full).map_err(|e| fault(&full, e))? {
            let entry = entry.map_err(|e| fault(&full, e))?;
            let name = entry.file_name().to_string_lossy().to_string();
            if is_helper_name(&name) || dir.is_empty() && (name == ".orchard" || name == ".git") {
                continue;
            }
            let rel = if dir.is_empty() { name } else { format!("{dir}/{name}") };
            let is_dir = entry.file_type().map_err(|e| fault(&entry.path(), e))?.is_dir();
            if ignore::ignored(&rules, &rel, is_dir) {
                left_out.insert(if is_dir { format!("{rel}/") } else { rel });
            } else if is_dir {
                open.push((entry.path(), rel, std::rc::Rc::clone(&rules)));
            } else {
                found.push((rel, entry.path()));
            }
        }
    }
    Ok((found, left_out))
}

/// `always`: files that are read even when an ignore rule names them.
fn scan_working_files(folder: &Path, follow: Follow, always: &BTreeSet<String>) -> Result<Scan> {
    let mut out = BTreeMap::new();
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos())
        .to_string();

    let (mut found, ignored) = walk_folder(folder, follow)?;
    let mut scan = Scan { files: BTreeMap::new(), ignored };
    let wanted = always.iter().filter(|rel| scan.leaves_out(rel)).map(|rel| (rel.clone(), folder.join(rel)));
    found.extend(wanted.filter(|(_, full)| full.is_file()));
    for (rel, path) in found {
        let meta = std::fs::symlink_metadata(&path).map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot read {rel}: {e}")))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let bytes = std::fs::read(&path).map_err(|e| {
            OrchardError::new(ErrorCode::Fault, format!("cannot read {rel}: {e}"))
        })?;
        #[cfg(unix)]
        let (mode, ino, mtime_ns, ctime_ns) = {
            use std::os::unix::fs::MetadataExt;
            let exec = (meta.mode() & 0o111) != 0;
            let fm = if exec { FileMode::Exec } else { FileMode::File };
            let mt = (meta.mtime() as i128) * 1_000_000_000 + (meta.mtime_nsec() as i128);
            let ct = (meta.ctime() as i128) * 1_000_000_000 + (meta.ctime_nsec() as i128);
            (fm, meta.ino().to_string(), mt.to_string(), ct.to_string())
        };
        #[cfg(not(unix))]
        let (mode, ino, mtime_ns, ctime_ns) = {
            let mt = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0u128, |d| d.as_nanos());
            (FileMode::File, "0".to_string(), mt.to_string(), mt.to_string())
        };
        let stamp = FolderFileStamp {
            size: bytes.len() as i64,
            mtime: mtime_ns,
            ctime: ctime_ns,
            ino,
            mode: mode as i64,
            hash: String::new(),
            seen: now_ns.clone(),
            as_file: false,
            landed: true,
            masked: false,
        };
        out.insert(rel, (bytes, mode, stamp));
    }
    scan.files = out;
    Ok(scan)
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadResult {
    /// `landed`, `held` (it waits for votes), `conflict`, or what the door said before to the
    /// same change.
    pub state: String,
    pub line: String,
    /// The change on the line; empty when nothing landed.
    pub change: String,
    pub added: usize,
    pub changed: usize,
    pub deleted: usize,
    pub masked: Vec<String>,
    /// Files whose names cannot be stored, each with the reason. They were left out.
    pub skipped: Vec<String>,
    /// What the ignore rules left out: files, and folders with a `/` at the end.
    pub ignored: Vec<String>,
    /// Files the store holds that an ignore rule leaves out now. They stay in it as they are.
    pub now_ignored: Vec<String>,
    /// The whole answer of the door.
    pub answer: Answer,
}

pub fn read_folder(store: &mut Store, folder: &Path, line: &str, reason: &str, signer: &KeySigner, now_ms: i64) -> Result<ReadResult> {
    read_folder_as(store, folder, line, reason, signer, &ReadOptions::default(), now_ms)
}

/// How a folder is read in.
#[derive(Debug, Clone, Default)]
pub struct ReadOptions {
    /// The line gets the files of this folder, whatever it holds now. (Files that an ignore
    /// rule leaves out stay in it.)
    pub replace: bool,
    /// Which ignore files count.
    pub follow: Follow,
    /// Files that are read even when an ignore rule names them.
    pub always: BTreeSet<String>,
}

/// The newest change of a line, by first parents, that a folder held: one of `held`, or a
/// change that one of them was built on.
fn last_held<'a>(store: &Store, head: Option<&str>, held: impl Iterator<Item = &'a String>) -> Result<Option<String>> {
    let mut seen = BTreeSet::new();
    for id in held {
        if head.is_none() || store.change(id)?.is_none() {
            continue;
        }
        for c in first_parents(store, Some(id)) {
            if !seen.insert(c?.id) {
                break;
            }
        }
    }
    if seen.is_empty() {
        return Ok(None);
    }
    for c in first_parents(store, head) {
        let id = c?.id;
        if seen.contains(&id) {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// Reads a folder in and offers what changed. The change is made against the version the
/// folder was checked out at, so that work which others landed since is kept and merged.
/// A file that the store holds is never deleted because a new rule ignores it.
pub fn read_folder_as(store: &mut Store, folder: &Path, line: &str, reason: &str, signer: &KeySigner, options: &ReadOptions, now_ms: i64) -> Result<ReadResult> {
    check_ref_name(line)?;
    let _write_lock = StoreWriteLock::acquire(&store.dir)?;
    let reg = load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    let rules = load_checked_rules(&store.records, &store.id, &reg)?;
    let accepted = Accepted::of(&store.id, &rules);
    if reg.get(&signer.key_id).is_none_or(|k| k.revoked) {
        return fail(ErrorCode::NotAllowed, "the signing key is not a live key of this store: it is not registered, or it was revoked");
    }
    let trimmed_reason = reason.trim();
    if trimmed_reason.is_empty() {
        return fail(ErrorCode::NoReason, "the change gives no reason");
    }
    let hold_secrets = matches!(rules.get("secrets.mode").and_then(Value::as_str), Some("hold" | "block"));

    let old = load_folder_state(folder, &store.id);
    if old.read_only {
        return fail(ErrorCode::NotAllowed, "this folder is a view to read; work in a folder of its own");
    }
    let head = head_of(store, line)?;
    let known = match &old.base {
        Some(b) => store.change(b)?.is_some(),
        None => false,
    };
    let same_line = old.line.as_deref() == Some(line);
    // A new line that is read from a checkout starts at the version of that checkout. A folder
    // that was on another line and comes to this one is built on the newest change of this
    // line that it held.
    let base = if options.replace {
        head.clone()
    } else if known && (same_line || head.is_none()) {
        old.base.clone()
    } else {
        last_held(store, head.as_deref(), old.base.iter().chain(old.lines.values()))?
    };
    let base_files = store.files_at(base.as_deref())?;
    // A file that the checkout did not hand out, or that this key may not read, is not here.
    let gate = read_gate(store, Some(signer))?;
    let is_absent = |path: &String| old.absent.contains(path) || (!gate.may(path) && !old.files.contains_key(path));
    let mut scan = scan_working_files(folder, options.follow, &options.always)?;
    let scanned = std::mem::take(&mut scan.files);
    let largest = rule_num(&rules, "limits.file_bytes");

    store.scanned.clear();
    let mut entries = Vec::new();
    let mut listing = BTreeMap::new();
    let mut new_stamps = BTreeMap::new();
    let (mut added, mut changed, mut deleted) = (0usize, 0usize, 0usize);
    let mut masked_paths = Vec::new();
    let mut skipped = Vec::new();
    let portable = rule_on(&rules, "paths.portable");
    for (rel, (raw_bytes, mode, mut stamp)) in scanned {
        if let Some(why) = path_problem(&rel, portable) {
            // (One that the version holds already stays in it as it is.)
            if let Some(f) = base_files.get(&rel) {
                listing.insert(rel.clone(), (f.hash.clone(), f.mode));
                stamp.hash.clone_from(&f.hash);
                stamp.mode = f.mode as i64;
                new_stamps.insert(rel, stamp);
            }
            skipped.push(why);
            continue;
        }
        if raw_bytes.len() as i64 > largest {
            return fail(ErrorCode::TooBig, format!("\"{rel}\" has {} bytes; the limit of this store is {largest}", raw_bytes.len()));
        }
        let checked = scan_and_mask_for(&raw_bytes, &accepted);
        if let Some(found) = checked.findings.first() {
            if hold_secrets {
                return fail(ErrorCode::Secret, format!("a secret was found in \"{rel}\" (line {}); nothing was stored", found.line));
            }
            stamp.masked = true;
            masked_paths.push(rel.clone());
        }
        for id in [content_id_of(&raw_bytes)?, content_id_of(&checked.masked)?] {
            if store.records.last("gray", &id)?.is_some() {
                return fail(ErrorCode::HiddenContent, format!("content {id} in \"{rel}\" is hidden and cannot be re-committed"));
            }
        }
        let cid = put_bytes(&mut store.files, &checked.masked)?;
        stamp.hash.clone_from(&cid);
        if let Some(f) = base_files.get(&rel).filter(|_| old.absent.contains(&rel) && old.files.get(&rel).is_some_and(|o| o.hash == cid)) {
            // (An older version of such a file, from when the key could read it, is no change.)
            listing.insert(rel.clone(), (f.hash.clone(), f.mode));
            new_stamps.insert(rel, stamp);
            continue;
        }
        store.scanned.insert(cid.clone());
        let old = base_files.get(&rel);
        // A system without the executable mark, and a link kept as a file, say nothing about it.
        let mode = match old.and_then(|f| FileMode::from_u64(f.mode)) {
            Some(m) if matches!(m, FileMode::Link | FileMode::GitLink) || cfg!(not(unix)) => m,
            _ => mode,
        };
        stamp.mode = mode as i64;
        if old.is_none_or(|f| f.hash != cid || f.mode != mode as u64) {
            *(if old.is_some() { &mut changed } else { &mut added }) += 1;
            entries.push(ChangeEntry { path: rel.clone(), hash: Some(cid.clone()), mode });
        }
        listing.insert(rel.clone(), (cid, mode as u64));
        new_stamps.insert(rel, stamp);
    }
    let mut now_ignored = Vec::new();
    for (path, f) in &base_files {
        if !new_stamps.contains_key(path) && scan.leaves_out(path) {
            listing.insert(path.clone(), (f.hash.clone(), f.mode));
            now_ignored.push(path.clone());
        } else if !new_stamps.contains_key(path) && is_absent(path) {
            listing.insert(path.clone(), (f.hash.clone(), f.mode));
        } else if !new_stamps.contains_key(path) && f.mode != FileMode::GitLink as u64 {
            deleted += 1;
            entries.push(ChangeEntry { path: path.clone(), hash: None, mode: FileMode::File });
        }
    }
    if entries.is_empty() {
        if let Some(why) = skipped.first() {
            return fail(ErrorCode::BadPath, format!("{why}. No other file changed. (The owner can set \"paths.portable\" to false in the rule book to keep such paths exactly.)"));
        }
        return fail(ErrorCode::NoChange, "the change touches no file");
    }

    let reason_id = put_reason(store, trimmed_reason, &accepted)?;
    note_staged(store, &signer.key_id, entries.iter().filter_map(|e| e.hash.as_deref()).chain([reason_id.as_str()]))?;
    let offer = Offer { line, base: base.as_deref(), author: &signer.key_id, reason: &reason_id, entries, extra: BTreeMap::new(), scheduled: false };
    let packet = Packet::new(&store.id, offer)?;
    let answer = propose_in(store, signer, &packet, None, now_ms)?;

    // The folder moves on to the new version only when it holds exactly the files of it. In
    // every other case its next read is made against the same version as this one.
    let landed = answer.change.clone().filter(|_| answer.state == "landed");
    let on_line = store.files_at(landed.as_deref())?;
    let same = |path: &String, (hash, mode): &(String, u64)| on_line.get(path).is_some_and(|f| f.hash == *hash && f.mode == *mode);
    let equal = landed.is_some() && on_line.len() == listing.len() && listing.iter().all(|(p, l)| same(p, l));
    for (path, stamp) in &mut new_stamps {
        let unchanged = base_files.get(path).is_some_and(|f| f.hash == stamp.hash);
        stamp.landed = unchanged || listing.get(path).is_some_and(|l| same(path, l));
    }
    let mut lines = old.lines;
    if let (Some(l), Some(b)) = (old.line, old.base) {
        lines.insert(l, b);
    }
    lines.remove(line);
    let state = FolderState { line: Some(line.to_string()), base: if equal { landed.clone() } else { base }, files: new_stamps, absent: old.absent, read_only: false, lines };
    save_folder_state(folder, &store.id, &state)?;
    Ok(ReadResult { state: answer.state.clone(), line: line.to_string(), change: landed.unwrap_or_default(), added, changed, deleted, masked: masked_paths, skipped, ignored: scan.ignored.into_iter().collect(), now_ignored, answer })
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckoutResult {
    pub line: String,
    pub change: String,
    pub written: usize,
    pub removed: usize,
    /// Files that hold a secret-looking value, which the version holds masked. The file of the
    /// folder is the only place with the real value, so it stays as it is.
    pub kept: Vec<String>,
    /// Files with a name that is never written on this computer: inside `.git`, for one.
    #[serde(rename = "notWritten")]
    pub not_written: Vec<NotWritten>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NotWritten {
    pub path: String,
    pub why: String,
}

/// Finds a link on the way from a folder to one of its files, or at the place of the file.
/// (On Windows a junction is one too.) Whoever writes through a link writes somewhere else.
struct Links<'a> {
    folder: &'a Path,
    /// Folders that are no links.
    plain: BTreeSet<String>,
}

impl Links<'_> {
    /// The link, as a path in the folder.
    fn on_the_way(&mut self, rel: &str) -> Option<String> {
        let ends = rel.match_indices('/').map(|(i, _)| i).chain([rel.len()]);
        for end in ends {
            let at = &rel[..end];
            if self.plain.contains(at) {
                continue;
            }
            if std::fs::symlink_metadata(self.folder.join(at)).is_ok_and(|m| m.file_type().is_symlink()) {
                return Some(at.to_string());
            }
            if end < rel.len() {
                self.plain.insert(at.to_string());
            }
        }
        None
    }
}

/// Writes every file of a version: for the program's own work. A command of a user goes through
/// `checkout_for`.
pub fn checkout_folder(store: &Store, folder: &Path, line_or_change: &str, force: bool) -> Result<CheckoutResult> {
    checkout_for(store, folder, line_or_change, force, &ReadGate::open())
}

/// Writes the files of a version that the reader may read. The others are not here: they are
/// not named, and what lies under such a name in the folder is not touched. A store may come
/// from somebody else, so every path is looked at here again, and nothing goes through a link.
pub fn checkout_for(store: &Store, folder: &Path, line_or_change: &str, force: bool, gate: &ReadGate) -> Result<CheckoutResult> {
    let target_change = resolve_version(store, line_or_change)?;
    let mut target_files = store.files_at(Some(&target_change))?;
    let mut absent: BTreeSet<String> = target_files.keys().filter(|p| !gate.may(p)).cloned().collect();
    let not_written: Vec<NotWritten> = target_files
        .keys()
        .filter(|p| !absent.contains(*p))
        .filter_map(|p| Some(NotWritten { path: p.clone(), why: unsafe_here(p)? }))
        .collect();
    absent.extend(not_written.iter().map(|n| n.path.clone()));
    // (An early build could store the files of a shelf or a bisect. Those of this folder stay as
    // they are, and the next read takes the stored ones out of the line.)
    target_files.retain(|p, _| !absent.contains(p) && !is_helper_path(p));

    let mut links = Links { folder, plain: BTreeSet::new() };
    let mut replaced = BTreeSet::new();
    for rel in target_files.keys() {
        let Some(at) = links.on_the_way(rel) else { continue };
        if at != *rel {
            return fail(ErrorCode::Dirty, format!("a link, \"{at}\", is where the project has a folder. Nothing is written through a link, and nothing was written. Take the link away, then try again"));
        }
        if !force {
            return fail(ErrorCode::Dirty, format!("\"{rel}\" is a link here, and the project has a file there; nothing was written. Take the link away, or put the file in its place with --force"));
        }
        replaced.insert(rel.clone());
    }
    let mut old_state = load_folder_state(folder, &store.id);
    old_state.files.retain(|p, _| !is_helper_path(p));
    let register = load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    let accepted = Accepted::of(&store.id, &load_checked_rules(&store.records, &store.id, &register)?);
    let is_masked_here = |rel: &str, bytes: &[u8]| {
        let Some(f) = target_files.get(rel) else { return false };
        let scan = scan_and_mask_for(bytes, &accepted);
        !scan.findings.is_empty() && id_of(Domain::Content, &scan.masked) == f.hash
    };

    if !force && folder.exists() {
        let mut current = scan_working_files(folder, Follow::All, &BTreeSet::new())?.files;
        // A file that the ignore rules leave out is in nobody's way, but one that this checkout
        // would write or take away is looked at like every other.
        for rel in target_files.keys().chain(old_state.files.keys()) {
            let full = folder.join(rel);
            if !current.contains_key(rel) && std::fs::symlink_metadata(&full).is_ok_and(|m| m.is_file()) {
                let bytes = std::fs::read(&full).map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot read {rel}: {e}")))?;
                current.insert(rel.clone(), (bytes, FileMode::File, FolderFileStamp::nothing()));
            }
        }
        for (rel, (bytes, _, _)) in current.iter().filter(|(rel, _)| !absent.contains(*rel)) {
            let disk_hash = id_of(Domain::Content, bytes);
            match old_state.files.get(rel) {
                Some(st) if st.hash == disk_hash && st.landed => {}
                _ => {
                    if target_files.get(rel).map(|f| f.hash.as_str()) != Some(disk_hash.as_str()) && !is_masked_here(rel, bytes) {
                        return fail(
                            ErrorCode::Dirty,
                            format!("the folder holds uncommitted changes in \"{rel}\"; nothing was written"),
                        );
                    }
                }
            }
        }
    }

    std::fs::create_dir_all(folder).map_err(|e| {
        OrchardError::new(ErrorCode::Fault, format!("cannot create folder: {e}"))
    })?;

    let mut removed = 0usize;
    for old_rel in old_state.files.keys() {
        if !target_files.contains_key(old_rel) && !absent.contains(old_rel) && unsafe_here(old_rel).is_none() && links.on_the_way(old_rel).is_none() {
            let p = folder.join(old_rel);
            if p.exists() {
                let _ = std::fs::remove_file(&p);
                removed += 1;
            }
        }
    }

    let (mut written, mut kept) = (0usize, Vec::new());
    let mut new_stamps: BTreeMap<String, FolderFileStamp> = old_state.files.iter().filter(|(rel, _)| absent.contains(*rel)).map(|(rel, s)| (rel.clone(), s.clone())).collect();
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos())
        .to_string();

    for (rel, f) in &target_files {
        let bytes = get_bytes(&store.files, &f.hash)?.ok_or_else(|| {
            OrchardError::new(ErrorCode::NotLocal, format!("content {} is not local", f.hash))
        })?;
        let dest = folder.join(rel);
        // (Never the mask over the real value.)
        let here = std::fs::symlink_metadata(&dest).ok().filter(std::fs::Metadata::is_file).and_then(|_| std::fs::read(&dest).ok());
        let masked = here.as_ref().is_some_and(|h| *h != bytes && is_masked_here(rel, h));
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                OrchardError::new(ErrorCode::Fault, format!("cannot create parent dir: {e}"))
            })?;
        }
        if masked {
            kept.push(rel.clone());
        } else {
            if replaced.contains(rel) {
                // The link itself goes, never what it leads to.
                std::fs::remove_file(&dest).or_else(|_| std::fs::remove_dir(&dest)).map_err(|e| {
                    OrchardError::new(ErrorCode::Fault, format!("cannot take the link {rel} away: {e}"))
                })?;
            }
            std::fs::write(&dest, &bytes).map_err(|e| {
                OrchardError::new(ErrorCode::Fault, format!("cannot write {rel}: {e}"))
            })?;
            written += 1;
        }
        #[cfg(unix)]
        if f.mode == FileMode::Exec as u64 {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o755));
        }
        #[cfg(unix)]
        let meta = std::fs::metadata(&dest).map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
        #[cfg(unix)]
        let (ino, mtime, ctime) = {
            use std::os::unix::fs::MetadataExt;
            let mt = (meta.mtime() as i128) * 1_000_000_000 + (meta.mtime_nsec() as i128);
            let ct = (meta.ctime() as i128) * 1_000_000_000 + (meta.ctime_nsec() as i128);
            (meta.ino().to_string(), mt.to_string(), ct.to_string())
        };
        #[cfg(not(unix))]
        let (ino, mtime, ctime) = ("0".to_string(), now_ns.clone(), now_ns.clone());
        new_stamps.insert(
            rel.clone(),
            FolderFileStamp {
                size: here.filter(|_| masked).map_or(bytes.len(), |h| h.len()) as i64,
                mtime,
                ctime,
                ino,
                mode: f.mode as i64,
                hash: f.hash.clone(),
                seen: now_ns.clone(),
                as_file: false,
                landed: true,
                masked,
            },
        );
    }

    let line_name = if line_or_change.starts_with("c_") && line_or_change.len() == 66 {
        None
    } else {
        Some(line_or_change.to_string())
    };
    let new_state = FolderState {
        line: line_name.clone(),
        base: Some(target_change.clone()),
        files: new_stamps,
        absent,
        read_only: false,
        lines: BTreeMap::new(),
    };
    save_folder_state(folder, &store.id, &new_state)?;

    Ok(CheckoutResult {
        line: line_name.unwrap_or_else(|| target_change.clone()),
        change: target_change,
        written,
        removed,
        kept,
        not_written,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusResult {
    pub line: Option<String>,
    pub base: Option<String>,
    pub added: Vec<String>,
    pub changed: Vec<String>,
    pub deleted: Vec<String>,
    /// What the ignore rules left out: files, and folders with a `/` at the end.
    pub ignored: Vec<String>,
    pub clean: bool,
}

pub fn folder_status(store: &Store, folder: &Path, line_opt: Option<&str>) -> Result<StatusResult> {
    folder_status_for(store, folder, line_opt, &ReadGate::open())
}

/// A file of the store that the reader may not read is not named.
pub fn folder_status_for(store: &Store, folder: &Path, line_opt: Option<&str>, gate: &ReadGate) -> Result<StatusResult> {
    let fstate = load_folder_state(folder, &store.id);
    let line = line_opt
        .map(ToString::to_string)
        .or_else(|| fstate.line.clone())
        .or_else(|| Some("main".to_string()));
    let base = match &fstate.base {
        Some(b) => Some(b.clone()),
        None => {
            if let Some(ref l) = line {
                store
                    .records
                    .get("refs", l)?
                    .map(|(v, _)| decode_ref(&v).map(|r| r.target))
                    .transpose()?
                    .flatten()
            } else {
                None
            }
        }
    };
    let base_files = store.files_at(base.as_deref())?;
    let mut found = scan_working_files(folder, Follow::All, &BTreeSet::new())?;
    let current = std::mem::take(&mut found.files);

    let mut added = Vec::new();
    let mut changed = Vec::new();
    let mut deleted = Vec::new();
    let register = load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    let accepted = Accepted::of(&store.id, &load_checked_rules(&store.records, &store.id, &register)?);

    for (rel, (bytes, mode, _)) in &current {
        let scan = scan_and_mask_for(bytes, &accepted);
        let cid = id_of(Domain::Content, &scan.masked);
        match base_files.get(rel) {
            None => added.push(rel.clone()),
            Some(_) if !gate.may(rel) => {}
            Some(old) if old.hash != cid || (cfg!(unix) && old.mode <= 1 && old.mode != *mode as u64) => changed.push(rel.clone()),
            _ => {}
        }
    }
    for old_rel in base_files.keys() {
        if !current.contains_key(old_rel) && !found.leaves_out(old_rel) && !fstate.absent.contains(old_rel) && gate.may(old_rel) {
            deleted.push(old_rel.clone());
        }
    }
    let clean = added.is_empty() && changed.is_empty() && deleted.is_empty();
    Ok(StatusResult {
        line,
        base,
        added,
        changed,
        deleted,
        ignored: found.ignored.into_iter().collect(),
        clean,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct HistoryEntry {
    pub change: String,
    pub author: String,
    pub person: String,
    /// The name of the AI actor that made the change. `person` is then the person behind it.
    pub actor: Option<String>,
    pub time: i64,
    pub reason: String,
    pub files: usize,
    /// `false`: a change of files that the reader may not read. Only its id and its time are
    /// told; the other fields are empty.
    #[serde(skip_serializing_if = "Clone::clone")]
    pub readable: bool,
    /// The reason is not told, because the change also touches files that the reader may not read.
    #[serde(rename = "reasonClosed", skip_serializing_if = "std::ops::Not::not")]
    pub reason_closed: bool,
}

/// The words that stand in the place of what is not told.
pub const REASON_CLOSED: &str = "(the reason is not shown: this change also touches files your key may not read)";
pub const CHANGE_CLOSED: &str = "(a change of files your key may not read)";

/// Who did something, in words: `ann`, or `helper (AI of ann)` for what an AI actor did.
pub fn made_by(person: &str, actor: Option<&str>) -> String {
    actor.map_or_else(|| person.to_string(), |name| format!("{name} (AI of {person})"))
}

pub fn history_of(store: &Store, line_or_change: &str, limit: usize) -> Result<Vec<HistoryEntry>> {
    history_for(store, line_or_change, limit, &ReadGate::open())
}

/// Only the files that the reader may read are counted, and only what the reader may be told
/// is told ([`ReadGate::told`]).
pub fn history_for(store: &Store, line_or_change: &str, limit: usize, gate: &ReadGate) -> Result<Vec<HistoryEntry>> {
    let reg = load_checked_register(&store.records, &store.id, &store.genesis.owner)?;
    let start = resolve_version(store, line_or_change)?;
    let mut out = Vec::new();
    let mut cur = Some(start);
    while let Some(cid) = cur {
        if out.len() >= limit {
            break;
        }
        let Some(c) = store.change(&cid)? else {
            break;
        };
        cur = c.parents.first().cloned();
        let told = gate.told(&c.author, reg.person_of(&c.author), c.entries.iter().map(|e| e.path.as_str()));
        let reason = if told.all { get_bytes(&store.files, &c.reason)?.and_then(|b| String::from_utf8(b).ok()) } else { None };
        out.push(HistoryEntry {
            change: c.id,
            person: if told.any { reg.person_of(&c.author).unwrap_or(&c.author).to_string() } else { String::new() },
            actor: reg.actor_of(&c.author).filter(|_| told.any).map(String::from),
            author: if told.any { c.author } else { String::new() },
            time: c.time,
            reason: reason.unwrap_or_default(),
            files: told.files,
            readable: told.any,
            reason_closed: told.any && !told.all,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize)]
pub struct DiffFile {
    pub path: String,
    pub kind: String,
    pub patch: String,
}

pub fn diff_versions(
    store: &Store,
    from_ref: Option<&str>,
    to_ref: &str,
) -> Result<Vec<DiffFile>> {
    diff_for(store, from_ref, to_ref, &ReadGate::open())
}

/// A file that the reader may not read is not named, and none of its lines is shown.
pub fn diff_for(store: &Store, from_ref: Option<&str>, to_ref: &str, gate: &ReadGate) -> Result<Vec<DiffFile>> {
    let to_id = resolve_version(store, to_ref)?;
    let from_id = match from_ref {
        Some(f) => Some(resolve_version(store, f)?),
        None => store
            .change(&to_id)?
            .and_then(|c| c.parents.first().cloned()),
    };
    let old_files = store.files_at(from_id.as_deref())?;
    let new_files = store.files_at(Some(&to_id))?;

    let mut all_paths: BTreeSet<String> = BTreeSet::new();
    for k in old_files.keys() {
        all_paths.insert(k.clone());
    }
    for k in new_files.keys() {
        all_paths.insert(k.clone());
    }

    let mut diffs = Vec::new();
    for path in all_paths.into_iter().filter(|p| gate.may(p)) {
        let old = old_files.get(&path);
        let new = new_files.get(&path);
        if old.map(|f| &f.hash) == new.map(|f| &f.hash) {
            continue;
        }
        diffs.push(diff_file(store, path, old.map(|f| f.hash.as_str()), new.map(|f| f.hash.as_str())));
    }
    Ok(diffs)
}

/// The changed lines of one file, from the content `old` to the content `new`.
fn diff_file(store: &Store, path: String, old: Option<&str>, new: Option<&str>) -> DiffFile {
    let kind = match (old, new) {
        (None, Some(_)) => "added",
        (Some(_), None) => "deleted",
        _ => "changed",
    };
    let text = |id: Option<&str>| {
        id.and_then(|h| get_bytes(&store.files, h).ok().flatten())
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default()
    };
    let patch = simple_unified_diff(&path, &text(old), &text(new));
    DiffFile { path, kind: kind.to_string(), patch }
}

/// The changed lines of what is offered, against the change that it is built on: a person who
/// votes sees what they vote on, of the files they may read.
pub fn diff_of_offer(store: &Store, base: Option<&str>, entries: &[ChangeEntry], gate: &ReadGate) -> Result<Vec<DiffFile>> {
    let before = store.files_at(base)?;
    let shown = entries.iter().filter(|e| gate.may(&e.path));
    Ok(shown.map(|e| diff_file(store, e.path.clone(), before.get(&e.path).map(|f| f.hash.as_str()), e.hash.as_deref())).collect())
}

fn simple_unified_diff(path: &str, old_text: &str, new_text: &str) -> String {
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    let mut out = format!("--- a/{path}\n+++ b/{path}\n");
    let max = old_lines.len().max(new_lines.len());
    for i in 0..max {
        let o = old_lines.get(i).copied();
        let n = new_lines.get(i).copied();
        if o == n {
            if let Some(l) = o {
                out.push_str(&format!(" {l}\n"));
            }
        } else {
            if let Some(l) = o {
                out.push_str(&format!("-{l}\n"));
            }
            if let Some(l) = n {
                out.push_str(&format!("+{l}\n"));
            }
        }
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct UndoRedoResult {
    pub line: String,
    pub from: String,
    pub to: String,
    pub kind: String,
}

fn moved(line: &str, kind: &str, (from, to): (String, String)) -> UndoRedoResult {
    UndoRedoResult { line: line.to_string(), from, to, kind: kind.to_string() }
}

pub fn undo_line(store: &Store, line: &str, signer: &KeySigner, now_ms: i64) -> Result<UndoRedoResult> {
    Ok(moved(line, "undo", crate::door::undo(store, signer, line, now_ms)?))
}

pub fn redo_line(store: &Store, line: &str, signer: &KeySigner, now_ms: i64) -> Result<UndoRedoResult> {
    Ok(moved(line, "redo", crate::door::redo(store, signer, line, now_ms)?))
}

pub fn resolve_version(store: &Store, name_or_id: &str) -> Result<String> {
    if name_or_id.len() == 66 && name_or_id.starts_with("c_") {
        if store.change(name_or_id)?.is_none() {
            return fail(ErrorCode::Unknown, format!("there is no change {name_or_id}"));
        }
        return Ok(name_or_id.to_string());
    }
    check_ref_name(name_or_id)?;
    let Some((val, _)) = store.records.get("refs", name_or_id)? else {
        return fail(
            ErrorCode::Unknown,
            format!("there is no line named \"{name_or_id}\""),
        );
    };
    let rv = decode_ref(&val)?;
    rv.target.ok_or_else(|| {
        OrchardError::new(
            ErrorCode::Unknown,
            format!("there is no line named \"{name_or_id}\""),
        )
    })
}
