//! Putting a change onto a line that moved on since the change was made. Work of other people
//! is never lost: a file both sides changed is merged, or the change is in conflict. The same
//! answers as `src/door/rebase.mjs` of the JavaScript version.

use std::collections::BTreeMap;

use orchard_core::change::{ChangeEntry, FileMode};
use orchard_core::content::{content_id_of, get_bytes, put_bytes};
use orchard_core::enc::Value;
use orchard_core::errors::{ErrorCode, OrchardError, Result};
use orchard_core::hash::{id_from_bytes, Domain};
use orchard_core::ledger::{decode_event, read_all_rows};
use orchard_core::paths::by_bytes;
use orchard_core::secrets::{scan_and_mask_for, Accepted};
use orchard_core::store::Store;
use orchard_core::tree::FlatFile;

use crate::checks::apply;
use crate::merge3::{merge3, Merged, MAX_BYTES};
use crate::proposals::{Conflict, Packet, PROPOSALS_LOG};

pub enum Rebased {
    Clean { entries: Vec<ChangeEntry>, merged: Vec<String> },
    Conflict(Vec<Conflict>),
}

/// The changes of a line by first parents, newest first, from `head` on.
pub fn first_parents<'a>(store: &'a Store, head: Option<&str>) -> impl Iterator<Item = Result<orchard_core::change::ChangeRecord>> + 'a {
    let mut cur = head.map(ToString::to_string);
    std::iter::from_fn(move || {
        let id = cur.take()?;
        match store.change(&id) {
            Ok(Some(c)) => {
                cur = c.parents.first().cloned();
                Some(Ok(c))
            }
            Ok(None) => Some(Err(OrchardError::new(ErrorCode::Unknown, format!("there is no change {id}")))),
            Err(e) => Some(Err(e)),
        }
    })
}

/// Is `ancestor` in the history of `head`, by first parents?
pub fn is_on_line(store: &Store, head: Option<&str>, ancestor: &str) -> Result<bool> {
    for c in first_parents(store, head) {
        if c?.id == ancestor {
            return Ok(true);
        }
    }
    Ok(false)
}

type Side = Option<(String, u64)>;

fn side(f: Option<&FlatFile>) -> Side {
    f.map(|f| (f.hash.clone(), f.mode))
}

/// The versions that a conflict on this line was solved for: when the same version is brought
/// again, the line keeps its own.
fn solved_before(store: &Store, packet: &Packet, base: &str, head: &str) -> Result<BTreeMap<String, Vec<Side>>> {
    let mut out: BTreeMap<String, Vec<Side>> = BTreeMap::new();
    for row in read_all_rows(store, PROPOSALS_LOG)? {
        let Ok(ev) = decode_event(&row.body) else { continue };
        let Some(t) = ev.data.get("together").and_then(Value::as_map).filter(|_| ev.kind == "withdraw") else { continue };
        let at = t.get("head").and_then(Value::as_bytes).and_then(|b| id_from_bytes(b, Some(Domain::Change)).ok());
        let Some(at) = at.filter(|at| at != base && t.get("ref").and_then(Value::as_str) == Some(packet.line.as_str())) else { continue };
        if !(is_on_line(store, Some(head), &at).unwrap_or(false) && is_on_line(store, Some(&at), base).unwrap_or(false)) {
            continue;
        }
        for f in t.get("files").and_then(Value::as_list).unwrap_or(&[]) {
            let Some([path, hash, mode]) = f.as_list() else { continue };
            let Some(path) = path.as_str() else { continue };
            let hash = hash.as_bytes().and_then(|b| id_from_bytes(b, Some(Domain::Content)).ok());
            let mode = match mode.as_str() {
                Some("exec") => FileMode::Exec,
                Some("link") => FileMode::Link,
                Some("gitlink") => FileMode::GitLink,
                _ => FileMode::File,
            };
            out.entry(path.to_string()).or_default().push(hash.map(|h| (h, mode as u64)));
        }
    }
    Ok(out)
}

fn reads_as_json(bytes: &[u8]) -> bool {
    serde_json::from_slice::<serde::de::IgnoredAny>(bytes).is_ok()
}

pub fn rebase(store: &mut Store, packet: &Packet, head: &str, accepted: &Accepted) -> Result<Rebased> {
    let whole = |kind: &str, why: &str| Ok(Rebased::Conflict(vec![Conflict { kind: kind.into(), why: Some(why.into()), ..Default::default() }]));
    if let Some(base) = &packet.base {
        if !is_on_line(store, Some(head), base).unwrap_or(false) {
            return whole("no-merge", "the change was built on a change that is not in the history of the line (the line was moved back, or the change belongs to another line)");
        }
    }
    let base_files = store.files_at(packet.base.as_deref())?;
    let head_files = store.files_at(Some(head))?;
    let solved = match &packet.base {
        Some(b) => solved_before(store, packet, b, head)?,
        None => BTreeMap::new(),
    };
    let (mut entries, mut merged, mut conflicts) = (Vec::new(), Vec::new(), Vec::new());
    for e in &packet.entries {
        let b = side(base_files.get(&e.path));
        let o = side(head_files.get(&e.path));
        let t: Side = e.hash.clone().map(|h| (h, e.mode as u64));
        // Both sides did the same, or this version was put together with the line before.
        if t == o || solved.get(&e.path).is_some_and(|l| l.contains(&t)) {
            continue;
        }
        if o == b {
            entries.push(e.clone());
            continue;
        }
        if t == b {
            continue;
        }
        let mut conflict = |kind: &str, why: Option<&str>, lines: Vec<serde_json::Value>| {
            let id = |s: &Side| s.as_ref().map(|s| s.0.clone());
            conflicts.push(Conflict { path: e.path.clone(), kind: kind.into(), base: id(&b), ours: id(&o), theirs: id(&t), why: why.map(Into::into), lines });
        };
        let (Some((oh, om)), Some((th, tm))) = (&o, &t) else {
            conflict("delete-modify", None, vec![]);
            continue;
        };
        if [Some(*om), Some(*tm), b.as_ref().map(|b| b.1)].iter().flatten().any(|m| *m > FileMode::Exec as u64) {
            conflict("no-merge", Some("a link is changed on both sides"), vec![]);
            continue;
        }
        let mode = match &b {
            Some((_, bm)) if tm == bm => *om,
            Some((_, bm)) if om != bm && om != tm => {
                conflict("no-merge", Some("the executable mark is changed on both sides"), vec![]);
                continue;
            }
            _ => *tm,
        };
        let entry = |hash: String| ChangeEntry { path: e.path.clone(), hash: Some(hash), mode: FileMode::from_u64(mode).unwrap_or(FileMode::File) };
        if th == oh {
            entries.push(entry(oh.clone()));
            continue;
        }
        let read = |h: &str| get_bytes(&store.files, h);
        let (ob, tb) = (read(oh)?, read(th)?);
        let bb = b.as_ref().map(|b| read(&b.0)).transpose()?;
        let (Some(ob), Some(tb), false) = (ob, tb, matches!(bb, Some(None))) else {
            conflict("no-merge", None, vec![]);
            continue;
        };
        let bb = bb.flatten();
        if [Some(&ob), Some(&tb), bb.as_ref()].iter().flatten().any(|x| x.len() > MAX_BYTES) {
            conflict("too-large", None, vec![]);
            continue;
        }
        let bytes = match merge3(bb.as_deref(), &ob, &tb) {
            Merged::Clean(bytes) => bytes,
            Merged::Conflict(kind, places) => {
                conflict(kind, None, places.iter().map(crate::merge3::Place::to_json).collect());
                continue;
            }
        };
        let json = std::path::Path::new(&e.path).extension().is_some_and(|x| x.eq_ignore_ascii_case("json"));
        if json && bb.as_deref().is_none_or(reads_as_json) && reads_as_json(&ob) && reads_as_json(&tb) && !reads_as_json(&bytes) {
            conflict("structural", Some("the merged text no longer reads as JSON"), vec![]);
            continue;
        }
        if !scan_and_mask_for(&bytes, accepted).findings.is_empty() {
            conflict("structural", Some("the merged text holds a secret-looking value"), vec![]);
            continue;
        }
        if store.records.last("gray", &content_id_of(&bytes)?)?.is_some() {
            conflict("structural", Some("the merged text holds text that was hidden in this store"), vec![]);
            continue;
        }
        if bytes == ob {
            if mode != *om {
                entries.push(entry(oh.clone()));
            }
            continue;
        }
        entries.push(entry(put_bytes(&mut store.files, &bytes)?));
        merged.push(e.path.clone());
    }
    if !conflicts.is_empty() {
        conflicts.sort_by(|a, b| by_bytes(&a.path, &b.path));
        return Ok(Rebased::Conflict(conflicts));
    }
    match apply(&head_files, &entries) {
        Err(e) if e.code == ErrorCode::BadPath => whole("structural", &e.message),
        Err(e) => Err(e),
        Ok(_) => Ok(Rebased::Clean { entries, merged }),
    }
}
