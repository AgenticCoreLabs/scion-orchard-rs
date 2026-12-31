use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use orchard_core::enc::{decode, encode, Value};
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::hash::{id_from_bytes, id_to_bytes, Domain};
use orchard_core::keys::KeySigner;
use orchard_core::ledger::{decode_ledger_row, now_ms, read_all_rows, read_ledger};
use orchard_core::rulebook::{load_checked_rules, rule_on, rule_words};
use orchard_core::store::Store;
use orchard_governance::gate::{read_gate, ReadGate};
use orchard_governance::publish::{public_now, Release};
use orchard_governance::signing::append_ledger;
use orchard_vcs::door::check_line_is_open;
use orchard_vcs::reviews::held_from_leaving;
use orchard_vcs::work::history_for;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::util::head_files;

pub const CI_LOG: &str = "runs";
pub const OUTBOUND_LOG: &str = "outbound";

#[derive(Debug, Clone, Serialize)]
pub struct OutboundLogEntry {
    pub id: String,
    pub door: String,
    pub line: String,
    pub by: String,
    pub files: usize,
    pub withheld: usize,
    pub status: String,
    pub reason: String,
    pub at: i64,
}

/// What happened at an outside door.
#[derive(Clone, Copy)]
pub(crate) enum Outbound<'a> {
    /// Which guard said no, and the error code.
    Refused(&'static str, ErrorCode),
    /// The bytes that leave, and for a question the name of the model that gets them.
    Sent(&'a [u8], Option<&'a str>),
}

/// One row for each send and each refusal of an outside door, in the form of
/// `src/truth/outbound-rows.mjs` of the JavaScript version. The refusal of a key the store
/// does not know is not written down: the row would name nobody, and rows are never deleted.
pub(crate) fn record_outbound_event(
    store: &Store,
    signer: &KeySigner,
    door: &str,
    line: &str,
    counts: (usize, usize),
    what: Outbound<'_>,
) -> Result<()> {
    if matches!(what, Outbound::Refused(..)) && orchard_governance::register_of(store)?.get(&signer.key_id).is_none() {
        return Ok(());
    }
    let (files, withheld) = counts;
    let mut about = BTreeMap::from([
        ("kind".to_string(), Value::Text("files".into())),
        ("line".to_string(), Value::Text(line.into())),
        ("contents".to_string(), Value::Int(files as i64)),
        ("withheld".to_string(), Value::Int(withheld as i64)),
    ]);
    let refused = match what {
        Outbound::Refused(guard, code) => Some((guard, code)),
        Outbound::Sent(bytes, model) => {
            about.insert("bytes".to_string(), Value::Int(bytes.len() as i64));
            about.insert("hash".to_string(), Value::Bytes(Sha256::digest(bytes).to_vec()));
            if let Some(m) = model {
                about.insert("model".to_string(), Value::Text(m.into()));
            }
            None
        }
    };
    let word = |w: Option<&str>| w.map_or(Value::Null, |w| Value::Text(w.into()));
    let body = encode(&Value::List(vec![
        Value::Int(1),
        Value::Text(if refused.is_some() { "refuse" } else { "send" }.into()),
        Value::Text(door.into()),
        Value::Bytes(id_to_bytes(&signer.key_id, Some(Domain::Key))?),
        Value::Int(now_ms()),
        word(refused.map(|r| r.0)),
        word(refused.map(|r| r.1.info().code)),
        Value::Map(about),
    ]))?;
    store.records.append(OUTBOUND_LOG, door, &body)?;
    store.records.settle()
}

/// Which guard of the outside doors gave this refusal.
pub(crate) fn guard_of(e: &OrchardError) -> &'static str {
    match e.message.as_str() {
        m if m.starts_with("the outside door") => "door",
        m if m.starts_with("the change ") => "break-glass",
        _ => "class",
    }
}

/// Lists all recorded sends and refusals of the outside doors.
pub fn outbound_log(store: &Store) -> Result<Vec<OutboundLogEntry>> {
    let mut out = Vec::new();
    for row in read_all_rows(store, OUTBOUND_LOG)? {
        let damaged = || OrchardError::new(ErrorCode::Damaged, "a row of the outbound log is not readable");
        let Value::List(v) = decode(&row.body)? else { return Err(damaged()) };
        if v.len() == 4 {
            // (An older form of these rows, from before the first release.)
            let ev = decode_ledger_row(&row)?;
            let word = |k: &str| ev.payload.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
            let count = |k: &str| ev.payload.get(k).and_then(|v| v.as_i64()).unwrap_or(0) as usize;
            out.push(OutboundLogEntry { id: ev.id.clone(), door: word("door"), line: word("line"), by: ev.who.clone(), files: count("files"), withheld: count("withheld"), status: word("status"), reason: word("reason"), at: ev.at });
            continue;
        }
        let [_, what, door, key, time, guard, code, Value::Map(about)] = v.as_slice() else { return Err(damaged()) };
        let word = |v: &Value| v.as_str().unwrap_or("").to_string();
        let count = |k: &str| about.get(k).and_then(|v| v.as_i64()).unwrap_or(0) as usize;
        let refused = what.as_str() == Some("refuse");
        out.push(OutboundLogEntry {
            id: format!("{OUTBOUND_LOG}#{}", row.seq),
            door: word(door),
            line: about.get("line").map(word).unwrap_or_default(),
            by: key.as_bytes().and_then(|b| id_from_bytes(b, Some(Domain::Key)).ok()).unwrap_or_default(),
            files: count("contents"),
            withheld: count("withheld"),
            status: if refused { "refused" } else { "ok" }.to_string(),
            reason: if refused { format!("{} ({})", word(guard), word(code)) } else { about.get("model").map(word).unwrap_or_default() },
            at: time.as_i64().unwrap_or(0),
        });
    }
    Ok(out)
}

pub(crate) fn check_outbound_caller(
    store: &Store,
    signer: &KeySigner,
    door: &str,
) -> Result<(orchard_core::registry::Register, String)> {
    let reg = orchard_core::registry::load_checked_register(
        &store.records,
        &store.id,
        &store.genesis.owner,
    )?;
    let Some(k) = reg.get(&signer.key_id) else {
        return fail(ErrorCode::NotAllowed, "signing key is not registered in this store");
    };
    let allowed_role = k.id == reg.owner
        || k.roles
            .iter()
            .any(|r| matches!(r.as_str(), "owner" | "admin" | "maintainer" | "reviewer"))
        || k.rights.iter().any(|r| *r == format!("door-{door}"));
    if k.revoked || k.kind == "actor" || !allowed_role {
        return fail(
            ErrorCode::NotAllowed,
            "outbound export requires an active owner, admin, maintainer, or reviewer person key",
        );
    }
    let people = orchard_governance::people::load_people_state(store)?;
    if people.builders.get(&k.person).is_some_and(|b| b.off) {
        return fail(
            ErrorCode::NotAllowed,
            format!("builder \"{}\" is switched off and cannot export", k.person),
        );
    }
    let person = k.person.clone();
    Ok((reg, person))
}

#[derive(Debug, Clone, Serialize)]
pub struct CiChangeItem {
    pub id: String,
    pub line: String,
    pub by: String,
    pub reason: String,
    pub time: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CiResultRecord {
    pub id: String,
    pub change: String,
    pub name: String,
    pub state: String,
    pub summary: String,
    pub artifact: Option<String>,
    pub by: String,
    pub at: i64,
}

/// Lists changes on a line, optionally stopping at (excluding) `since_change`. Of a change of
/// files that the reader may not read, only the id and the time are told; the reason of a
/// change is told to a reader of all its files.
pub fn ci_changes(store: &Store, line: &str, since: Option<&str>, gate: &ReadGate) -> Result<Vec<CiChangeItem>> {
    let hist = history_for(store, line, 1000, gate)?;
    let mut out = Vec::new();
    for h in hist {
        if let Some(s) = since {
            if h.change == s {
                break;
            }
        }
        out.push(CiChangeItem {
            id: h.change,
            line: line.to_string(),
            by: h.author,
            reason: h.reason,
            time: h.time,
        });
    }
    Ok(out)
}

/// What may leave through an outside door. `None`: the whole line. `Some`: only these
/// versions, which two persons released for publishing.
pub(crate) fn may_leave(store: &Store, door: &str, line: &str) -> Result<Option<Vec<Release>>> {
    let register = orchard_governance::register_of(store)?;
    let rules = load_checked_rules(&store.records, &store.id, &register)?;
    if !rule_words(&rules, "doors.on").contains(&door) {
        return fail(ErrorCode::StaysInside, format!("the outside door \"{door}\" is closed in this store (rule \"doors.on\"); nothing is sent through it"));
    }
    let cls = &store.genesis.cls;
    if cls != "code" {
        if !rule_on(&rules, "publish.on") {
            return fail(ErrorCode::StaysInside, format!("this is a store of class \"{cls}\"; only a code store is ever sent through an outside door, and the public release path of this store is switched off. Nothing was sent"));
        }
        if door != "ci" {
            return fail(ErrorCode::StaysInside, format!("this is a store of class \"{cls}\"; what was released for publishing leaves through the CI door only, never through the door \"{door}\". Nothing was sent"));
        }
        return public_now(store, now_ms()).map(Some);
    }
    if let Some(head) = orchard_vcs::door::head_of(store, line)? {
        if let Some(held) = held_from_leaving(store, &register, &head)?.first() {
            return fail(ErrorCode::StaysInside, format!("the change {held} landed by break-glass and has not been reviewed by another person yet; until then it, and everything built on it, is not sent out"));
        }
    }
    Ok(None)
}

/// Exports a JSON manifest of changes (and current head files) for CI pipelines.
pub(crate) fn is_outbound_withheld(
    rel: &str,
    hash: &str,
    gray: &BTreeMap<String, orchard_governance::hidden::GrayEntry>,
    restricted: &[orchard_governance::rights::RestrictedMark],
) -> bool {
    if gray.contains_key(hash) {
        return true;
    }
    for m in restricted {
        if !m.active {
            continue;
        }
        if m.kind == "file" && m.thing == rel {
            return true;
        }
        if m.kind == "folder" {
            let pref = m.thing.trim_end_matches('/');
            if pref.is_empty() || rel == pref || rel.starts_with(&format!("{pref}/")) {
                return true;
            }
        }
    }
    false
}

pub fn ci_export(
    store: &Store,
    line: &str,
    out_file: &Path,
    since: Option<&str>,
) -> Result<(String, usize, usize)> {
    let (dest, changes, exported, _) = ci_export_for_key(store, None, line, out_file, since)?;
    Ok((dest, changes, exported))
}

/// Exports a JSON manifest of changes and head files for CI, enforcing store class,
/// hidden/restricted withholding, builder status, and per-user `access set` folder rights.
pub fn ci_export_for_key(
    store: &Store,
    signer: Option<&KeySigner>,
    line: &str,
    out_file: &Path,
    since: Option<&str>,
) -> Result<(String, usize, usize, usize)> {
    let released = match may_leave(store, "ci", line) {
        Ok(r) => r,
        Err(e) => {
            if let Some(s) = signer {
                record_outbound_event(store, s, "ci", line, (0, 0), Outbound::Refused(guard_of(&e), e.code))?;
            }
            return Err(e);
        }
    };
    let caller_ctx = match signer {
        Some(s) => match check_outbound_caller(store, s, "ci").and_then(|v| check_line_is_open(store, &s.key_id, line).map(|()| v)) {
            Ok(v) => Some(v),
            Err(e) => {
                record_outbound_event(store, s, "ci", line, (0, 0), Outbound::Refused("key", e.code))?;
                return Err(e);
            }
        },
        None => None,
    };
    // (Of a store that sends only released versions, no history leaves.)
    let changes = if released.is_some() { vec![] } else { ci_changes(store, line, since, &read_gate(store, signer)?)? };
    let (mut head_id, mut files) = head_files(store, line)?;
    if let Some(list) = &released {
        head_id = None;
        files.retain(|p, e| list.iter().any(|r| r.line == line && r.path == *p && r.content == e.hash));
    }
    let gray = orchard_governance::hidden::load_gray(store)?;
    let restricted = orchard_governance::rights::restricted_list(store, false)?;
    let mut file_list: Vec<serde_json::Value> = Vec::new();
    let mut withheld = 0usize;
    for (p, e) in &files {
        if is_outbound_withheld(p, &e.hash, &gray, &restricted) {
            withheld += 1;
            continue;
        }
        if let Some((ref reg, ref person)) = caller_ctx {
            let chk = orchard_governance::rights::access_check(store, reg, person, Some(p))?;
            if !chk.read {
                withheld += 1;
                continue;
            }
        }
        file_list.push(serde_json::json!({ "path": p, "id": e.hash, "mode": e.mode }));
    }
    let exported_count = file_list.len();
    let manifest = serde_json::json!({
        "store": store.id,
        "line": line,
        "head": head_id,
        "changes": changes,
        "files": file_list,
        "withheld": withheld,
    });
    if let Some(parent) = out_file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("mkdir: {e}")))?;
        }
    }
    let body = serde_json::to_string_pretty(&manifest)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("json: {e}")))?;
    fs::write(out_file, body)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("write: {e}")))?;
    if let Some(s) = signer {
        record_outbound_event(store, s, "ci", line, (exported_count, withheld), Outbound::Sent(&fs::read(out_file).unwrap_or_default(), None))?;
    }
    Ok((
        out_file.to_string_lossy().to_string(),
        changes.len(),
        exported_count,
        withheld,
    ))
}

/// Fetches a content object by its `f_` ID into a local file for CI steps.
pub fn ci_fetch(store: &Store, out_file: &Path, content_id: &str) -> Result<usize> {
    let lines: Vec<String> = crate::util::list_all_refs(&store.records)?.into_iter().map(|r| r.name).collect();
    let mut inside = None;
    for line in lines.iter().filter(|l| head_files(store, l).is_ok_and(|(_, f)| f.values().any(|e| e.hash == content_id))) {
        match may_leave(store, "ci", line) {
            Ok(None) => inside = Some(Ok(())),
            Ok(Some(list)) if list.iter().any(|r| r.content == content_id) => inside = Some(Ok(())),
            Ok(Some(_)) => inside = inside.or(Some(fail(ErrorCode::StaysInside, "this content was not released for publishing; nothing was sent"))),
            Err(e) => inside = inside.or(Some(Err(e))),
        }
        if matches!(inside, Some(Ok(()))) {
            break;
        }
    }
    match inside {
        Some(answer) => answer?,
        // (It is at the head of no line: only the rules of the whole store decide.)
        None if may_leave(store, "ci", "main")?.is_some() => return fail(ErrorCode::StaysInside, "this content was not released for publishing; nothing was sent"),
        None => {}
    }
    let gray = orchard_governance::hidden::load_gray(store)?;
    if gray.contains_key(content_id) {
        return fail(
            ErrorCode::HiddenContent,
            format!("content {content_id} is hidden or purged and cannot be fetched"),
        );
    }
    let restricted = orchard_governance::rights::restricted_list(store, false)?;
    if !restricted.is_empty() {
        for r in crate::util::list_all_refs(&store.records)? {
            let (_, files) = head_files(store, &r.name)?;
            for (rel, entry) in &files {
                if entry.hash == content_id && is_outbound_withheld(rel, &entry.hash, &gray, &restricted) {
                    return fail(
                        ErrorCode::StaysInside,
                        format!("content {content_id} belongs to restricted path '{rel}' and cannot be fetched"),
                    );
                }
            }
        }
    }
    let bytes = orchard_core::content::get_bytes(&store.files, content_id)?
        .ok_or_else(|| OrchardError::new(ErrorCode::Unknown, format!("unknown content {content_id}")))?;
    if let Some(parent) = out_file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("mkdir: {e}")))?;
        }
    }
    fs::write(out_file, &bytes)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("write: {e}")))?;
    Ok(bytes.len())
}

/// A CI result is reported by a CI machine with the right `door-ci`, or by the owner or an admin.
fn may_report(store: &Store, signer: &KeySigner) -> Result<()> {
    let register = orchard_governance::register_of(store)?;
    if register.get(&signer.key_id).is_some_and(|k| !k.revoked && k.kind == "machine" && k.rights.iter().any(|r| r == "door-ci")) {
        return Ok(());
    }
    orchard_governance::gate::owner_or_admin(store, signer, "reporting a CI result without the key of a CI machine (right door-ci)").map(|_| ())
}

/// Records a signed CI check result (`pass`, `fail`, `running`, `skip`) for a change in the `runs` ledger log.
pub fn ci_record(
    store: &Store,
    signer: &KeySigner,
    change: &str,
    name: &str,
    state: &str,
    summary: Option<&str>,
    artifact: Option<&str>,
) -> Result<CiResultRecord> {
    may_report(store, signer)?;
    match state {
        "pass" | "fail" | "running" | "skip" | "error" => {}
        other => {
            return fail(
                ErrorCode::Usage,
                format!("unknown ci state \"{other}\" (use pass, fail, running, skip, error)"),
            )
        }
    }
    let mut payload = BTreeMap::new();
    payload.insert("change".to_string(), Value::Text(change.to_string()));
    payload.insert("name".to_string(), Value::Text(name.to_string()));
    payload.insert("state".to_string(), Value::Text(state.to_string()));
    payload.insert(
        "summary".to_string(),
        Value::Text(summary.unwrap_or("").to_string()),
    );
    if let Some(art) = artifact {
        payload.insert("artifact".to_string(), Value::Text(art.to_string()));
    }
    let ev = append_ledger(store, CI_LOG, "ci-result", payload, &[signer], now_ms())?;
    Ok(CiResultRecord {
        id: ev.id,
        change: change.to_string(),
        name: name.to_string(),
        state: state.to_string(),
        summary: summary.unwrap_or("").to_string(),
        artifact: artifact.map(|s| s.to_string()),
        by: ev.who,
        at: ev.at,
    })
}

/// Queries CI check results recorded for a change. If `latest_only` is true, keeps only the latest result per check name.
pub fn ci_results(store: &Store, change: &str, latest_only: bool) -> Result<Vec<CiResultRecord>> {
    let entries = read_ledger(store, CI_LOG)?;
    let mut all = Vec::new();
    for ev in entries {
        if ev.kind != "ci-result" {
            continue;
        }
        let ch = ev.payload.get("change").and_then(|v| v.as_str()).unwrap_or("");
        if ch != change {
            continue;
        }
        all.push(CiResultRecord {
            id: ev.id,
            change: ch.to_string(),
            name: ev.payload.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            state: ev.payload.get("state").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            summary: ev.payload.get("summary").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            artifact: ev
                .payload
                .get("artifact")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            by: ev.who,
            at: ev.at,
        });
    }
    if latest_only {
        let mut latest: BTreeMap<String, CiResultRecord> = BTreeMap::new();
        for r in all {
            latest.insert(r.name.clone(), r);
        }
        return Ok(latest.into_values().collect());
    }
    Ok(all)
}
