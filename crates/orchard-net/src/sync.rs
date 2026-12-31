use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use orchard_core::content::put_bytes;
use orchard_core::enc::Value;
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{now_ms, read_ledger, record_id_val, value_to_record_id};
use orchard_core::records::LogRow;
use orchard_core::store::{Store, StoreWriteLock};
use orchard_governance::gate::owner_or_admin;
use orchard_governance::register_of;
use orchard_governance::signing::append_ledger;
use orchard_vcs::advanced::lines_off;
use orchard_vcs::backup::{backup_store, restore_store};
use orchard_vcs::door::note_staged;
use orchard_vcs::verify::{note_kept_back, verify_store};
use serde::Serialize;

use crate::incoming::{keys_first, Taking};
use crate::other::{contents_in, is_server, missing, Other};
use crate::server::{load_remotes, remote_add};
use crate::util::list_all_refs;

pub const SYNC_LOG: &str = "sync";
pub const PARTS_LOG: &str = "parts";

#[derive(Debug, Clone, Serialize)]
pub struct CloneResult {
    pub from: String,
    pub into: String,
    pub store_id: String,
    pub changes: usize,
    pub objects: usize,
    /// The contents that the server named and did not give.
    pub kept_back: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncResult {
    pub remote: String,
    pub logs_pulled: usize,
    pub rows_pulled: usize,
    pub objects_pulled: usize,
    pub refs_updated: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PartRecord {
    pub id: String,
    pub kind: String,
    pub machine: String,
    pub folder: Option<String>,
    pub active: bool,
    pub by: String,
    pub at: i64,
}

fn server_token() -> Option<String> {
    std::env::var("ORCHARD_SERVER_TOKEN").ok().filter(|s| !s.is_empty())
}

/// Clones a store into `into`, with its exact history, and registers `origin`. The source is
/// the folder of a store, or the address of a server.
pub fn clone_store(source: &str, into: &Path) -> Result<CloneResult> {
    clone_store_as(source, into, None)
}

/// `clone_store` for a person: a server that limits who may read asks for their key.
pub fn clone_store_as(source: &str, into: &Path, signer: Option<&KeySigner>) -> Result<CloneResult> {
    if into.exists() && into.join("store.json").exists() {
        return fail(
            ErrorCode::Exists,
            format!("destination {} already contains a store", into.display()),
        );
    }
    let mut kept_back = 0;
    if is_server(source) {
        kept_back = clone_from_server(source, into, signer)?;
    } else {
        clone_folder(source, into)?;
    }

    let cloned = Store::open(into, true)?;
    let changes = usize::try_from(cloned.records.head("changes")?.seq).unwrap_or_default();
    let objects = cloned.files.list()?.len();
    let _ = remote_add(into, "origin", source, None);

    Ok(CloneResult {
        from: source.to_string(),
        into: into.display().to_string(),
        store_id: cloned.id,
        changes,
        objects,
        kept_back,
    })
}

fn clone_folder(source: &str, into: &Path) -> Result<()> {
    let src_path = Path::new(source);
    if !src_path.exists() {
        return fail(
            ErrorCode::Unknown,
            format!("source store '{source}' does not exist locally"),
        );
    }
    // A name nobody can guess, and never that of another clone: the folder holds the whole store.
    let tmp_bundle = std::env::temp_dir().join(format!("orchard_clone_{:032x}", rand::random::<u128>()));
    let src_store = Store::open(src_path, true)?;
    let made = backup_store(&src_store, &tmp_bundle).and_then(|_| restore_store(&tmp_bundle, into));
    let _ = std::fs::remove_dir_all(&tmp_bundle);
    made.map(|_| ())
}

/// The same as a fetch into a store that holds only the first record.
fn clone_from_server(url: &str, into: &Path, signer: Option<&KeySigner>) -> Result<usize> {
    if into.exists() {
        return fail(ErrorCode::Exists, format!("destination {} already exists", into.display()));
    }
    let other = Other::open(url, server_token().as_deref(), signer)?;
    let first = other.genesis()?;
    let filled = Store::begin(into, other.id(), &first.body).and_then(|mut store| {
        take_from(&mut store, &other, "taken")?;
        let found = verify_store(&store, false)?;
        match found.problems.into_iter().next() {
            Some(p) => fail(ErrorCode::Damaged, format!("the store on the server does not check: {p}")),
            None => Ok(found.counts.kept_back),
        }
    });
    if filled.is_err() {
        let _ = std::fs::remove_dir_all(into); // it was not there before
    }
    filled
}

struct Taken {
    logs: usize,
    rows: usize,
    contents: usize,
    lines: usize,
}

fn lines_in(rows: &[(String, Vec<LogRow>)]) -> BTreeSet<&str> {
    rows.iter().filter(|(log, _)| log == "moves").flat_map(|(_, r)| r).map(|r| r.key.as_str()).collect()
}

/// A line that is not where its log says would make every comparison wrong.
fn lines_must_stand(store: &Store) -> Result<()> {
    let off = lines_off(store)?;
    if off.is_empty() {
        return Ok(());
    }
    fail(
        ErrorCode::Damaged,
        format!("{} of the store {} not where the log says; run \"orchard repair lines\" in {}", off.join(", "), if off.len() == 1 { "is" } else { "are" }, store.dir.display()),
    )
}

/// Takes in what the other store has and this one has not: all of it, or nothing. The caller
/// holds the lock of the store.
fn take_from(dst: &mut Store, other: &Other, doing: &str) -> Result<Taken> {
    other.must_be(dst)?;
    lines_must_stand(dst)?;
    // What the rows name is read after the rows: the changes after the moves, the keys last.
    let mut news: Vec<(String, Vec<LogRow>)> = Vec::new();
    for log in keys_first(other.logs()?).into_iter().rev() {
        let apart = other.apart(dst, &log)?;
        let rows = missing(&log, &apart.ours, apart.theirs, doing)?;
        if !rows.is_empty() {
            news.push((log, rows));
        }
    }
    news.reverse();
    // The rows are written when all contents are here, so that a connection that breaks
    // leaves no change without its files.
    let mut contents = 0usize;
    let have: BTreeSet<String> = contents_in(dst)?.into_iter().collect();
    let wanted: Vec<String> = other.contents()?.into_iter().filter(|id| !have.contains(id)).collect();
    rows_would_do(dst, &news)?;
    for id in wanted {
        if let Some(bytes) = other.content(&id)? {
            put_bytes(&mut dst.files, &bytes)?;
            contents += 1;
        }
    }
    dst.files.flush()?;
    dst.records.transaction(|_| take_rows(dst, &news))?;
    dst.records.settle()?;
    if is_from_server(other) {
        let changes = news.iter().filter(|(log, _)| log == "changes").flat_map(|(_, rows)| rows);
        note_kept_back(dst, changes.map(|r| r.body.as_slice()))?;
    }
    for (author, content) in other.sent()? {
        note_staged(dst, &author, std::iter::once(content.as_str()))?;
    }
    Ok(Taken { logs: news.len(), rows: news.iter().map(|(_, r)| r.len()).sum(), contents, lines: lines_in(&news).len() })
}

fn is_from_server(other: &Other) -> bool {
    matches!(other, Other::Server(_))
}

/// Tries the rows and takes them back, so that a refused one stops the contents too.
fn rows_would_do(dst: &Store, news: &[(String, Vec<LogRow>)]) -> Result<()> {
    let mut refused = None;
    let _ = dst.records.transaction(|_| {
        refused = take_rows(dst, news).err();
        fail::<()>(ErrorCode::NoChange, "only tried")
    });
    refused.map_or(Ok(()), Err)
}

fn take_rows(dst: &Store, news: &[(String, Vec<LogRow>)]) -> Result<()> {
    let mut taking = Taking::new(dst);
    for (log, rows) in news {
        for r in rows {
            taking.take(log, r.seq, &r.key, &r.body)?;
        }
    }
    taking.done()
}

/// The name and the place of the store that was asked for.
fn remote_of(store_dir: &Path, name: Option<&str>) -> Result<(String, String)> {
    if !store_dir.join("store.json").exists() {
        return fail(ErrorCode::NoStore, format!("there is no store in {}", store_dir.display()));
    }
    let remotes = load_remotes(store_dir)?;
    match name {
        Some(n) => Ok(remotes.into_iter().find(|r| r.name == n).map_or_else(|| (n.to_string(), n.to_string()), |r| (r.name, r.url))),
        None => remotes
            .into_iter()
            .next()
            .map(|r| (r.name, r.url))
            .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, "no remote configured; run 'orchard remote add origin <url-or-path>'")),
    }
}

/// Fetches new rows and content objects from a local or HTTP remote store into `store_dir`.
/// What is new in this store stays. When both stores went on with the same line, nothing is taken.
pub fn sync_from_remote(
    store_dir: &Path,
    remote_name: Option<&str>,
    signer: Option<&KeySigner>,
) -> Result<SyncResult> {
    let (name, place) = remote_of(store_dir, remote_name)?;
    let _write_lock = StoreWriteLock::acquire(store_dir)?;
    let mut dst = Store::open(store_dir, false)?;
    let other = Other::open(&place, server_token().as_deref(), signer)?;
    let taken = take_from(&mut dst, &other, &format!("taken from \"{name}\""))?;

    // Only a live key of this store signs that it fetched.
    let register = register_of(&dst)?;
    if let Some(s) = signer.filter(|s| register.get(&s.key_id).is_some_and(|k| !k.revoked)) {
        let mut payload = BTreeMap::new();
        payload.insert("remote".to_string(), Value::Text(name.clone()));
        payload.insert("rows".to_string(), Value::Int(taken.rows as i64));
        payload.insert("objects".to_string(), Value::Int(taken.contents as i64));
        let _ = append_ledger(&dst, SYNC_LOG, "sync-pull", payload, &[s], now_ms());
    }

    Ok(SyncResult {
        remote: name,
        logs_pulled: taken.logs,
        rows_pulled: taken.rows,
        objects_pulled: taken.contents,
        refs_updated: taken.lines,
    })
}

pub fn load_parts(store: &Store, kind_filter: Option<&str>) -> Result<Vec<PartRecord>> {
    let entries = read_ledger(store, PARTS_LOG)?;
    let mut map: BTreeMap<String, PartRecord> = BTreeMap::new();
    for ev in entries {
        match ev.kind.as_str() {
            "part-add" => {
                let kind = ev.payload.get("kind").and_then(|v| v.as_str()).unwrap_or("cache").to_string();
                let machine = ev.payload.get("machine").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let folder = ev.payload.get("folder").and_then(|v| v.as_str()).map(|s| s.to_string());
                map.insert(
                    ev.id.clone(),
                    PartRecord {
                        id: ev.id,
                        kind,
                        machine,
                        folder,
                        active: true,
                        by: ev.who,
                        at: ev.at,
                    },
                );
            }
            "part-remove" => {
                if let Some(pid) = ev.payload.get("part").and_then(value_to_record_id) {
                    if let Some(p) = map.get_mut(&pid) {
                        p.active = false;
                    }
                }
            }
            _ => {}
        }
    }
    Ok(map
        .into_values()
        .filter(|p| p.active && (kind_filter.is_none() || Some(p.kind.as_str()) == kind_filter))
        .collect())
}

pub fn part_add(
    store: &Store,
    signer: &KeySigner,
    kind: &str,
    machine: &str,
    folder: Option<&str>,
) -> Result<PartRecord> {
    owner_or_admin(store, signer, "registering a cache or a seed")?;
    let mut payload = BTreeMap::new();
    payload.insert("kind".to_string(), Value::Text(kind.to_string()));
    payload.insert("machine".to_string(), Value::Text(machine.to_string()));
    if let Some(f) = folder {
        payload.insert("folder".to_string(), Value::Text(f.to_string()));
    }
    let ev = append_ledger(store, PARTS_LOG, "part-add", payload, &[signer], now_ms())?;
    Ok(PartRecord {
        id: ev.id,
        kind: kind.to_string(),
        machine: machine.to_string(),
        folder: folder.map(|s| s.to_string()),
        active: true,
        by: ev.who,
        at: ev.at,
    })
}

pub fn part_remove(store: &Store, signer: &KeySigner, part_id: &str) -> Result<PartRecord> {
    owner_or_admin(store, signer, "taking out a cache or a seed")?;
    let existing = load_parts(store, None)?;
    let mut p = existing
        .into_iter()
        .find(|x| x.id == part_id)
        .ok_or_else(|| {
            orchard_core::errors::OrchardError::new(ErrorCode::Unknown, format!("unknown part {part_id}"))
        })?;
    let mut payload = BTreeMap::new();
    payload.insert("part".to_string(), record_id_val(part_id)?);
    append_ledger(store, PARTS_LOG, "part-remove", payload, &[signer], now_ms())?;
    p.active = false;
    Ok(p)
}

/// Pushes new objects, ledger rows, and refs from `store_dir` to a local or HTTP/HTTPS remote store.
pub fn push_to_remote(store_dir: &Path, remote_name: Option<&str>) -> Result<SyncResult> {
    push_to_remote_with_token(store_dir, remote_name, server_token().as_deref())
}

/// Pushes new objects, ledger rows, and refs from `store_dir` to a local or HTTP/HTTPS remote store
/// using an explicit optional bearer token. What is new in the other store stays. When both
/// stores went on with the same line, nothing is sent.
pub fn push_to_remote_with_token(
    store_dir: &Path,
    remote_name: Option<&str>,
    token: Option<&str>,
) -> Result<SyncResult> {
    push_to_remote_as(store_dir, remote_name, token, None)
}

/// The same for a person. Their key signs what is sent, so the server knows who brought a
/// file: only then can a change that waits for votes be approved there.
pub fn push_to_remote_as(
    store_dir: &Path,
    remote_name: Option<&str>,
    token: Option<&str>,
    signer: Option<&KeySigner>,
) -> Result<SyncResult> {
    let (name, place) = remote_of(store_dir, remote_name)?;
    let doing = format!("sent to \"{name}\"");
    if !is_server(&place) {
        // A push into a folder is what that store would take from this one.
        let dst_dir = Path::new(&place);
        if !dst_dir.join("store.json").exists() {
            return fail(ErrorCode::NoStore, format!("there is no store in {}", dst_dir.display()));
        }
        let _write_lock = StoreWriteLock::acquire(dst_dir)?;
        let mut dst = Store::open(dst_dir, false)?;
        let here = Store::open(store_dir, true)?;
        lines_must_stand(&here)?;
        let here = Other::Folder(Box::new(here));
        let taken = take_from(&mut dst, &here, &doing)?;
        return Ok(SyncResult {
            remote: name,
            logs_pulled: taken.logs,
            rows_pulled: taken.rows,
            objects_pulled: taken.contents,
            refs_updated: taken.lines,
        });
    }

    let local = Store::open(store_dir, true)?;
    let other = Other::open(&place, token, signer)?;
    other.must_be(&local)?;
    lines_must_stand(&local)?;

    // The rows the server has not, each checked here as the server will check it: a store that
    // holds a forged record sends nothing at all.
    let there = other.logs()?;
    let kept = other.kept_logs()?;
    let mut news: Vec<(String, Vec<LogRow>)> = Vec::new();
    let mut checking = Taking::new(&local);
    for log in keys_first(local.records.logs()?).into_iter().filter(|l| !kept.contains(l)) {
        let (rows, head) = if there.contains(&log) {
            let apart = other.apart(&local, &log)?;
            (missing(&log, &apart.theirs, apart.ours, &doing)?, apart.their_head)
        } else {
            (orchard_core::ledger::read_all_rows(&local, &log)?, 0)
        };
        let mut next = head;
        let mut out = Vec::with_capacity(rows.len());
        for mut r in rows {
            checking.check(&log, &r)?;
            next += 1;
            r.seq = next; // its place in the log of the server
            out.push(r);
        }
        if !out.is_empty() {
            news.push((log, out));
        }
    }
    checking.done()?;

    // The contents first (the server checks their hashes), then the rows, then the lines.
    let have: BTreeSet<String> = other.contents()?.into_iter().collect();
    let mut contents = 0usize;
    let Other::Server(server) = &other else { return fail(ErrorCode::Fault, "this is no server") };
    for id in contents_in(&local)?.into_iter().filter(|id| !have.contains(id)) {
        if let Some(bytes) = orchard_core::content::get_bytes(&local.files, &id)? {
            server.post(&format!("/content/{id}"), "application/octet-stream", &bytes)?;
            contents += 1;
        }
    }
    for (log, rows) in &news {
        for chunk in rows.chunks(200) {
            let rows: Vec<_> = chunk
                .iter()
                .map(|r| serde_json::json!({ "seq": r.seq, "key": r.key, "body_hex": hex::encode(&r.body) }))
                .collect();
            server.post_json(&format!("/log/{log}"), &serde_json::json!({ "rows": rows }))?;
        }
    }
    // An early server has to be told where the lines are that moved. A newer one
    // knows it from the moves, and only checks it.
    let moved = lines_in(&news);
    let refs: Vec<_> = list_all_refs(&local.records)?.into_iter().filter(|r| moved.contains(r.name.as_str())).collect();
    if !refs.is_empty() {
        server.post_json("/refs", &serde_json::json!({ "refs": refs }))?;
    }

    Ok(SyncResult {
        remote: name,
        logs_pulled: news.len(),
        rows_pulled: news.iter().map(|(_, r)| r.len()).sum(),
        objects_pulled: contents,
        refs_updated: refs.len(),
    })
}
